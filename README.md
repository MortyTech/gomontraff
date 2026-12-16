# GoMonTraff — High-Performance eBPF traffic usage exporter wrriten in Go + C
A production-grade, standalone network traffic exporter written in **Go** and **eBPF (C)**  
using `cilium/ebpf` and CO-RE (Compile Once – Run Everywhere).
This tool attaches eBPF classifier programs to both the ingress and egress traffic streams of a specific network interface via Traffic Control (`clsact` qdisc).  
It efficiently aggregates packet sizes matching a dynamic routing LPM (Longest Prefix Match) Trie map in kernel-space, and exposes these data deltas natively to a Prometheus scraping endpoint using 100% atomic batch map operations.
You can use tools like Prometheus, InfluxDB, or even ClickHouse (with a broker like Vector) to aggregate and SUM these metrics values ​​and bill your users, or use this as a simple monitoring tool

---

## Features

- **Architectural Excellence:** Built entirely using pure Go (`cilium/ebpf`) and standard BTF-annotated C code. **No runtime dependencies** on BCC, LLVM/Clang, or host kernel headers.
- **True CO-RE (Compile Once - Run Everywhere):** Uses `vmlinux.h` to read kernel data structures safely across different Linux kernel versions without recompilation.
- **IPv4 and IPv6**, including VLAN / QinQ tagged frames.
- **Internal traffic exclusion:** traffic between a monitored IP and a peer in `EXCLUDE_SUBNETS` is not counted.
- **Lossless windows:** the kernel keeps per-CPU cumulative totals; user space sums them and publishes the difference per window.
- **Safe cleanup:** on `SIGINT` / `SIGTERM` only this tool's own TC filters are removed; other filters and the `clsact` qdisc stay.
- **Docker Ready:** Ready to build and run inside a Docker container
---
## Architecture Diagram
```text
               +-------------------------------------------------+
               |                   KERNEL SPACE                  |
               |                                                 |
  [Ingress] ---> [TC clsact filter]                              |
               |         |                                       |
  [Egress]  ---> [TC clsact filter]                              |
               |         |                                       |
               |         v                                       |
               |   Is IP within       NO                         |
               |  Monitored Subnet? ------> (Allow Packet/Ignore)|
               |         |                                       |
               |         | YES                                   |
               |         v                                       |
               |  Atomic Add to BPF Map                          |
               |  (traffic_map Hash Map)                         |
               |                                                 |
               +-----------------|-------------------------------+
                                 |
                     Batch Read  | Atomic Lookup
                     and Delete  | & Clear Loop
                                 v
               +-----------------|-------------------------------+
               |                   USER SPACE                    |
               |                                                 |
               |        [traffic-exporter Go Daemon]             |
               |                     |                           |
               |                     v                           |
               |          Exposes Prometheus Metrics             |
               |             (Default: :8000/metrics)            |
               +-------------------------------------------------+
```
---
## Prerequisites

Before building or running the project, ensure your host environment satisfies the following requirements:

- **Operating System:** Linux Kernel version `5.8` or newer (required for eBPF HASH/LPM Trie batch operations and stable `clsact` attachments).
- **Go Toolchain:** Go `1.27` or later installed.
- **System Utilities:** `bpftool` must be installed on the system to extract the kernel's BTF data layer during compilation.
  - *Ubuntu/Debian:*
  ```bash
  sudo apt install linux-tools-common \
  linux-tools-$(uname -r) \
  linux-headers-$(uname -r) \
  build-essential \
  libelf-dev \
  libbpf-dev
  ```

---

## Compilation & Build Instructions

1. **Initialize the Project Workspace:**

```bash
git clone https://github.com/MortyTech/gomontraff.git
cd gomontraff/
go mod download
make

./gomontraff --help 
Usage of traffic-exporter:

Options:
  -h, --help      Show this help message and exit
  -v, --version   Show version information and exit

Environment Variables:
  MONITOR_INTERFACE   Target network interface to hook (default: "bond0")
  MONITOR_SUBNETS     Comma-separated IPv4/IPv6 subnets to track (default: "172.16.0.0/16,192.168.1.0/24")
  EXCLUDE_SUBNETS     Comma-separated peer subnets that are not counted (default: none)
  MAX_IPS             Maximum number of IPs tracked at the same time (default: 65536)
  REFRESH_INTERVAL    Window interval in seconds to poll & flush maps (default: 30)
  EXPORTER_BIND_ADDR  Prometheus HTTP listener binding address (default: "0.0.0.0")
  EXPORTER_PORT       Prometheus HTTP listener port (default: "8000")

./gomontraff --version
traffic-exporter version 1.1.0
```

---

## Environment Variables Configuration

The application is controlled entirely via environment variables. Configure them inline or through your orchestration environment:

| Environment Variable | Default Value | Description |
| --- | --- | --- |
| `MONITOR_INTERFACE` | `bond0` | Host interface to attach the eBPF filters to. |
| `MONITOR_SUBNETS` | `172.16.0.0/16,192.168.1.0/24` | Comma-separated IPv4/IPv6 subnets of the users to count. |
| `EXCLUDE_SUBNETS` | empty | Traffic whose other end is in one of these subnets is not counted (internal / switched traffic). |
| `MAX_IPS` | `65536` | Maximum IPs tracked at the same time. IPs idle for 10 windows are released. Each entry uses memory on every CPU. |
| `REFRESH_INTERVAL` | `30` | Window length in seconds. Match your Prometheus `scrape_interval` to it. |
| `EXPORTER_BIND_ADDR` | `0.0.0.0` | Address of the metrics server. It has no authentication: use a management IP or a firewall. |
| `EXPORTER_PORT` | `8000` | Port of the metrics server. |

Direction is seen from the monitored IP's side: egress on the interface is `tx`, ingress is `rx`.
If the interface itself does NAT, TC sees the translated address, not the private one.

---

## How to Run Standalone Mode

After succsussful build you can run stanalone binary
Because this tool interacts with kernel-level packet classifiers, **it must be run with root or `CAP_BPF` / `CAP_NET_ADMIN` privileges**:

```bash
sudo MONITOR_INTERFACE="eth0" \
     MONITOR_SUBNETS="10.0.0.0/8,172.16.0.0/12" \
     REFRESH_INTERVAL="10" \
     ./gomontraff
```
## Prometheus Exposition Metric Sample Output

Once running, the metrics server will expose the data delta calculated exactly within that current `REFRESH_INTERVAL` window. Stale metrics are wiped cleanly at the start of each window, forcing inactive IPs to drop out instead of presenting frozen counts.

Querying the endpoint via `curl http://127.0.0.1:8000/metrics` yields formatted outputs matching this behavior:

```text
# HELP traffic_bytes Network traffic delta in bytes within the last refresh window
# TYPE traffic_bytes gauge
traffic_bytes{direction="rx",interface="eth0",ip="10.0.0.15"} 410294
traffic_bytes{direction="tx",interface="eth0",ip="10.0.0.15"} 88412
traffic_bytes{direction="rx",interface="eth0",ip="192.0.2.92"} 1054
traffic_bytes{direction="tx",interface="eth0",ip="192.0.2.92"} 0
traffic_bytes{direction="rx",interface="eth0",ip="192.0.2.101"} 12495003
traffic_bytes{direction="tx",interface="eth0",ip="192.0.2.101"} 4210955
```
## Run by Docker-Compose Mode

```bash
git clone https://github.com/MortyTech/gomontraff.git
cd gomontraff/
docker compose up -d
```

## Docker run

```bash
git clone https://github.com/MortyTech/gomontraff.git
cd gomontraff/
docker build -t gomontraff .
docker run -d \
  --name gomontraff \
  --net=host \
  --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN --cap-add PERFMON \
  --security-opt no-new-privileges --read-only \
  -e MONITOR_INTERFACE="bond0" \
  -e MONITOR_SUBNETS="172.16.0.0/16,192.168.1.0/24" \
  -e EXCLUDE_SUBNETS="172.16.0.0/16,192.168.1.0/24" \
  -e REFRESH_INTERVAL="30" \
  -e EXPORTER_BIND_ADDR="0.0.0.0" \
  -e EXPORTER_PORT="8000" \
  --restart unless-stopped \
  gomontraff:latest
```
