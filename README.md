# GoMonTraff: per-IP traffic usage exporter (eBPF + Go)

GoMonTraff counts how many bytes each user IP sends and receives on a network
interface, and exposes the numbers for Prometheus or any TSDB that can scrape
the Prometheus format. Sum the samples over any period to bill users or to
monitor usage.

It attaches eBPF programs to the ingress and egress of the interface through
Traffic Control (`clsact`), using [`cilium/ebpf`](https://github.com/cilium/ebpf).
Packets are only observed, never changed or dropped.

## Features

- Per-IP `rx` / `tx` byte counting for the IPv4 and IPv6 subnets you choose.
- Internal (switched) traffic can be excluded by peer subnet.
- VLAN and QinQ tagged frames are counted.
- GSO/GRO aware: the headers of every segment are included.
- Each scrape returns the bytes since the previous one, so there is no timer to keep in step with your scraper.
- On exit it removes only its own TC filters.
- Static binary, shipped in a `scratch` image that runs without `privileged`.

## Architecture Diagram

```text
        ingress packet                         egress packet
              |                                      |
+-------------|--------------- KERNEL ---------------|-------------+
|             v                                      v             |
|    [TC: count_ingress]                    [TC: count_egress]     |
|      user = dst IP                          user = src IP        |
|      peer = src IP                          peer = dst IP        |
|             |                                      |             |
|             +------------------+-------------------+             |
|                                v                                 |
|          user in MONITOR_SUBNETS?  ---- no ----> not counted     |
|                                | yes                             |
|                                v                                 |
|          peer in EXCLUDE_SUBNETS?  ---- yes ---> not counted     |
|                                | no                              |
|                                v                                 |
|                  traffic_map (per-CPU hash)                      |
|            user IP -> running rx / tx byte totals                |
|                                |                                 |
+--------------------------------|---------------------------------+
                                 |  read only, on each scrape
+--------------------------------|--------- USER SPACE ------------+
|                                v                                 |
|                        sum over all CPUs                         |
|                                |                                 |
|                                v                                 |
|                  delta = total - previous total                  |
|                                |                                 |
|                                v                                 |
|                /metrics  (default port 8000)                     |
+--------------------------------|---------------------------------+
                                 v
                        Prometheus / TSDB
```

Counted or not, every packet continues to the next TC filter unchanged.

The user IP is the **source** address on egress (`tx`) and the **destination**
address on ingress (`rx`). The other end of the packet is the peer.

The kernel totals are only read, never reset while an IP is active, so no bytes
are lost between a read and a reset. IPs without traffic for 10 scrapes are
removed from the map.

## Quick start (Docker Compose)

```bash
git clone https://github.com/MortyTech/gomontraff.git
cd gomontraff/
# edit MONITOR_INTERFACE, MONITOR_SUBNETS and EXCLUDE_SUBNETS
nano docker-compose.yml
docker compose up -d --build
curl http://127.0.0.1:1450/metrics   # see "Scraping" before doing this in production
```

In the list form of `environment`, do not put quotes around values: they become
part of the value.

## Docker run

```bash
docker build --network host -t gomontraff .
docker run -d \
  --name gomontraff \
  --net=host \
  --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN --cap-add PERFMON \
  --security-opt no-new-privileges --read-only \
  -e MONITOR_INTERFACE="bond0" \
  -e MONITOR_SUBNETS="172.16.0.0/16,192.168.1.0/24" \
  -e EXCLUDE_SUBNETS="172.16.0.0/16,192.168.1.0/24" \
  --restart unless-stopped \
  gomontraff
```

On kernels older than 5.11 also add `--cap-add SYS_RESOURCE`.

## Configuration

Everything is set through environment variables.

| Variable | Default | Description |
| --- | --- | --- |
| `MONITOR_INTERFACE` | `bond0` | Interface to attach to. |
| `MONITOR_SUBNETS` | `172.16.0.0/16,192.168.1.0/24` | Comma-separated IPv4/IPv6 subnets of the users to count. |
| `EXCLUDE_SUBNETS` | empty | Traffic whose peer is in one of these subnets is not counted. |
| `MAX_IPS` | `65536` | Maximum IPs tracked at the same time. Each entry uses memory on every CPU. |
| `EXPORTER_BIND_ADDR` | `0.0.0.0` | Address of the metrics server. |
| `EXPORTER_PORT` | `8000` | Port of the metrics server. |

An invalid value stops the program with an error.

`EXCLUDE_SUBNETS` decides what counts as internal. For example, to bill only
traffic that leaves your network, list all your own ranges there, including the
monitored ones.

## Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `traffic_bytes{ip,direction,interface}` | gauge | Bytes since the previous scrape (the first scrape: since start). |
| `traffic_window_seconds{interface}` | gauge | Seconds covered by this scrape's `traffic_bytes` (the first scrape: since start). |
| `traffic_map_full_packets_total` | counter | Packets not counted because the map was full. If it grows, increase `MAX_IPS`. |

```text
# HELP traffic_bytes Network traffic delta in bytes since the previous scrape
# TYPE traffic_bytes gauge
traffic_bytes{direction="rx",interface="eth0",ip="10.0.0.15"} 410294
traffic_bytes{direction="tx",interface="eth0",ip="10.0.0.15"} 88412
traffic_bytes{direction="rx",interface="eth0",ip="2001:db8::15"} 12495003
traffic_bytes{direction="tx",interface="eth0",ip="2001:db8::15"} 4210955
# HELP traffic_window_seconds Seconds covered by the traffic_bytes samples of this scrape
# TYPE traffic_window_seconds gauge
traffic_window_seconds{interface="eth0"} 60.002
```

An IP with no traffic since the previous scrape is not listed.

## Scraping

The scrape interval is your accounting window.

```yaml
scrape_configs:
  - job_name: gomontraff
    scrape_interval: 1m
    static_configs:
      - targets: ["10.0.0.1:8000"]
```

**Scrape often: every minute is a good choice, and 5 to 10 minutes at the very
most.** Totals stay correct after a longer gap, but all of it arrives as one
spike with no time detail, and an exporter restart during the gap loses it all.

Total usage per IP over the last day, in PromQL:

```text
sum by (ip, direction) (sum_over_time(traffic_bytes[1d]))
```

Average rate in bytes per second, correct even after a gap:

```text
traffic_bytes / on (instance, interface) group_left traffic_window_seconds
```

The exporter cannot warn you that nobody is scraping it, so add an alert in
Prometheus (a rules file, not part of this program):

```yaml
groups:
  - name: gomontraff
    rules:
      - alert: GoMonTraffNotScraped
        expr: up{job="gomontraff"} == 0
        for: 3m
        annotations:
          summary: "Traffic on {{ $labels.instance }} is not being collected"
```

Keep in mind:

- **Use exactly one scraper.** Every request consumes the data, so a second Prometheus or a manual `curl` takes part of it.
- A response lost on the way is not sent again.
- Restarting the exporter loses the traffic since the last scrape.
- The endpoint has **no authentication** and lists your users' IPs. Bind it to a management address or firewall it.

## Requirements

- Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux`).
- Root, or `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`.
- For Docker builds: only Docker. The build reads BTF from the build host.

## Build without Docker

Needs Go 1.27+, `clang`, `llvm`, `make`, `bpftool` and the libbpf headers.

```bash
# Debian / Ubuntu (on Ubuntu, bpftool comes from linux-tools-$(uname -r))
sudo apt install clang llvm make libbpf-dev bpftool

go mod download
make
sudo MONITOR_INTERFACE=eth0 MONITOR_SUBNETS=10.0.0.0/8 ./gomontraff
```

`./gomontraff --help` lists the variables and `./gomontraff --version` prints the version.

## Limitations

- **NAT:** if the monitored interface itself does NAT, TC sees the translated address, not the user's private one.
- Traffic switched inside the host that never crosses the monitored interface is not seen.
- Sizes include the Ethernet header, not the frame checksum.
- For IPv6 packets with extension headers, or tunnelled traffic, the per-segment header correction is not applied.

## Upgrading from 1.0

- `REFRESH_INTERVAL` is gone; the variable is ignored.
- `traffic_bytes` now means "since the previous scrape".
- `privileged: true` is no longer needed.
- Version 1.0 could leave its filters behind after a crash. Check with `tc filter show dev <interface> ingress` (and `egress`); a reboot also clears them.

## License

[MIT](LICENSE)
