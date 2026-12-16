package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type stats -type ip_addr -type lpm_key bpf counter.bpf.c

const Version = "1.1.0"

const (
	// Fixed handle, so a restart replaces our filters instead of stacking new ones.
	filterHandle = 0x676d
	filterPrio   = 1
	// An IP with no traffic for this many windows is removed from the kernel map.
	idleWindows = 10
)

var (
	iface            = getEnv("MONITOR_INTERFACE", "bond0")
	monitorSubnets   = getEnv("MONITOR_SUBNETS", "172.16.0.0/16,192.168.1.0/24")
	excludeSubnets   = getEnv("EXCLUDE_SUBNETS", "")
	refreshInterval  = getEnv("REFRESH_INTERVAL", "30")
	exporterBindAddr = getEnv("EXPORTER_BIND_ADDR", "0.0.0.0")
	exporterPort     = getEnv("EXPORTER_PORT", "8000")
	maxIPs           = getEnv("MAX_IPS", "65536")
)

func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

// parseSubnets turns a comma-separated CIDR list into LPM trie keys.
// Any invalid entry is an error: skipping it would silently skew the accounting.
func parseSubnets(list string) ([]bpfLpmKey, error) {
	var keys []bpfLpmKey
	for _, cidr := range strings.Split(list, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		prefix = prefix.Masked()
		bits := prefix.Bits()
		if prefix.Addr().Is4() {
			bits += 96 // IPv4-mapped IPv6
		}
		keys = append(keys, bpfLpmKey{Prefixlen: uint32(bits), Addr: prefix.Addr().As16()})
	}
	return keys, nil
}

func loadSubnets(m *ebpf.Map, keys []bpfLpmKey) error {
	for _, key := range keys {
		if err := m.Put(&key, uint32(1)); err != nil {
			return err
		}
	}
	return nil
}

type ipState struct {
	total bpfStats
	idle  int
}

type sample struct {
	ip     string
	rx, tx uint64
}

// exporter publishes the last completed window as one consistent snapshot.
type exporter struct {
	traffic, drops *ebpf.Map
	seen           map[bpfIpAddr]*ipState
	lastDropped    uint64

	mu       sync.RWMutex
	snapshot []sample

	bytesDesc, dropDesc *prometheus.Desc
}

func newExporter(traffic, drops *ebpf.Map) *exporter {
	return &exporter{
		traffic: traffic,
		drops:   drops,
		seen:    make(map[bpfIpAddr]*ipState),
		bytesDesc: prometheus.NewDesc("traffic_bytes",
			"Network traffic delta in bytes within the last refresh window",
			[]string{"ip", "direction", "interface"}, nil),
		dropDesc: prometheus.NewDesc("traffic_map_full_packets_total",
			"Packets not counted because the kernel traffic map was full", nil, nil),
	}
}

// collect reads the cumulative kernel totals and stores the difference since
// the previous window. Active entries are never deleted, so no bytes are lost
// between a read and a delete.
func (e *exporter) collect() error {
	var (
		key    bpfIpAddr
		perCPU []bpfStats
		out    []sample
		stale  []bpfIpAddr
	)

	entries := e.traffic.Iterate()
	for entries.Next(&key, &perCPU) {
		var total bpfStats
		for _, v := range perCPU {
			total.RxBytes += v.RxBytes
			total.TxBytes += v.TxBytes
		}

		st := e.seen[key]
		if st == nil {
			st = &ipState{}
			e.seen[key] = st
		}
		rx, tx := total.RxBytes-st.total.RxBytes, total.TxBytes-st.total.TxBytes
		st.total = total

		if rx == 0 && tx == 0 {
			if st.idle++; st.idle >= idleWindows {
				stale = append(stale, key)
			}
			continue
		}
		st.idle = 0
		out = append(out, sample{netip.AddrFrom16(key.B).Unmap().String(), rx, tx})
	}

	if total, err := e.dropped(); err == nil && total > e.lastDropped {
		log.Printf("Warning: traffic map is full, %d packets were not counted. Increase MAX_IPS.", total-e.lastDropped)
		e.lastDropped = total
	}

	// Publish even after a partial read: the totals above are already consumed.
	e.mu.Lock()
	e.snapshot = out
	e.mu.Unlock()

	for _, k := range stale {
		if err := e.traffic.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			log.Printf("Error deleting idle entry: %v", err)
			continue
		}
		delete(e.seen, k)
	}

	return entries.Err()
}

func (e *exporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- e.bytesDesc
	ch <- e.dropDesc
}

func (e *exporter) Collect(ch chan<- prometheus.Metric) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, s := range e.snapshot {
		ch <- prometheus.MustNewConstMetric(e.bytesDesc, prometheus.GaugeValue, float64(s.rx), s.ip, "rx", iface)
		ch <- prometheus.MustNewConstMetric(e.bytesDesc, prometheus.GaugeValue, float64(s.tx), s.ip, "tx", iface)
	}

	if total, err := e.dropped(); err == nil {
		ch <- prometheus.MustNewConstMetric(e.dropDesc, prometheus.CounterValue, float64(total))
	}
}

func (e *exporter) dropped() (uint64, error) {
	var perCPU []uint64
	if err := e.drops.Lookup(uint32(0), &perCPU); err != nil {
		return 0, err
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total, nil
}

// attach adds (or replaces) our two filters. The returned function removes only
// those filters; the clsact qdisc stays, because other tools may be using it.
func attach(link netlink.Link, objs *bpfObjects) (func(), error) {
	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create clsact qdisc: %w", err)
	}

	var added []*netlink.BpfFilter
	detach := func() {
		for _, f := range added {
			if err := netlink.FilterDel(f); err != nil {
				log.Printf("Failed to remove filter %s: %v", f.Name, err)
			}
		}
	}

	for _, h := range []struct {
		name   string
		parent uint32
		prog   *ebpf.Program
	}{
		{"count_ingress", netlink.HANDLE_MIN_INGRESS, objs.CountIngress},
		{"count_egress", netlink.HANDLE_MIN_EGRESS, objs.CountEgress},
	} {
		f := &netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: link.Attrs().Index,
				Parent:    h.parent,
				Handle:    filterHandle,
				Priority:  filterPrio,
				Protocol:  unix.ETH_P_ALL,
			},
			Fd:           h.prog.FD(),
			Name:         h.name,
			DirectAction: true,
		}
		if err := netlink.FilterReplace(f); err != nil {
			detach()
			return nil, fmt.Errorf("add %s filter: %w", h.name, err)
		}
		added = append(added, f)
	}
	return detach, nil
}

func run() error {
	// Validate all configuration before touching the kernel.
	seconds, err := strconv.Atoi(refreshInterval)
	if err != nil || seconds <= 0 {
		return fmt.Errorf("REFRESH_INTERVAL must be a positive number of seconds, got %q", refreshInterval)
	}
	entryLimit, err := strconv.ParseUint(maxIPs, 10, 32)
	if err != nil || entryLimit == 0 {
		return fmt.Errorf("MAX_IPS must be a positive number, got %q", maxIPs)
	}
	monitored, err := parseSubnets(monitorSubnets)
	if err != nil {
		return fmt.Errorf("MONITOR_SUBNETS: %w", err)
	}
	if len(monitored) == 0 {
		return errors.New("MONITOR_SUBNETS is empty")
	}
	excluded, err := parseSubnets(excludeSubnets)
	if err != nil {
		return fmt.Errorf("EXCLUDE_SUBNETS: %w", err)
	}

	bindAddr := net.JoinHostPort(exporterBindAddr, exporterPort)
	listener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("unable to bind to %s: %w", bindAddr, err)
	}
	defer listener.Close()

	// Needed only on kernels older than 5.11.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Printf("Warning: could not remove memlock limit: %v", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return fmt.Errorf("read eBPF spec: %w", err)
	}
	spec.Maps["traffic_map"].MaxEntries = uint32(entryLimit)

	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()

	if err := loadSubnets(objs.MonitoredSubnets, monitored); err != nil {
		return fmt.Errorf("populate monitored subnets: %w", err)
	}
	if err := loadSubnets(objs.ExcludedSubnets, excluded); err != nil {
		return fmt.Errorf("populate excluded subnets: %w", err)
	}
	log.Printf("Monitoring %q, excluding peers in %q", monitorSubnets, excludeSubnets)

	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("find interface %s: %w", iface, err)
	}

	// Trap signals before attaching, so the filters are always cleaned up.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	detach, err := attach(link, &objs)
	if err != nil {
		return err
	}
	defer detach()

	exp := newExporter(objs.TrafficMap, objs.DroppedPackets)
	reg := prometheus.NewRegistry()
	reg.MustRegister(exp)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	defer server.Close()
	log.Printf("Serving http://%s/metrics for interface %s", bindAddr, iface)

	ticker := time.NewTicker(time.Duration(seconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := exp.collect(); err != nil {
				log.Printf("Error reading traffic map: %v", err)
			}
		case err := <-serveErr:
			return fmt.Errorf("HTTP server: %w", err)
		case <-ctx.Done():
			log.Printf("Signal caught, removing TC filters from %s...", iface)
			return nil
		}
	}
}

func main() {
	// --- 1. CLI Flags & Help Block ---
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of traffic-exporter:\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		fmt.Fprintf(os.Stderr, "  -h, --help      Show this help message and exit\n")
		fmt.Fprintf(os.Stderr, "  -v, --version   Show version information and exit\n\n")
		fmt.Fprintf(os.Stderr, "Environment Variables:\n")
		fmt.Fprintf(os.Stderr, "  MONITOR_INTERFACE   Target network interface to hook (default: \"bond0\")\n")
		fmt.Fprintf(os.Stderr, "  MONITOR_SUBNETS     Comma-separated IPv4/IPv6 subnets to track (default: \"172.16.0.0/16,192.168.1.0/24\")\n")
		fmt.Fprintf(os.Stderr, "  EXCLUDE_SUBNETS     Comma-separated peer subnets that are not counted (default: none)\n")
		fmt.Fprintf(os.Stderr, "  MAX_IPS             Maximum number of IPs tracked at the same time (default: 65536)\n")
		fmt.Fprintf(os.Stderr, "  REFRESH_INTERVAL    Window interval in seconds to poll & flush maps (default: 30)\n")
		fmt.Fprintf(os.Stderr, "  EXPORTER_BIND_ADDR  Prometheus HTTP listener binding address (default: \"0.0.0.0\")\n")
		fmt.Fprintf(os.Stderr, "  EXPORTER_PORT       Prometheus HTTP listener port (default: \"8000\")\n")
	}

	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.BoolVar(&showVersion, "v", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("traffic-exporter version %s\n", Version)
		os.Exit(0)
	}

	if err := run(); err != nil {
		log.Fatalf("Fatal: %v", err)
	}
}
