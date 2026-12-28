// +build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
// Pass the packet on to the next TC filter instead of ending the chain.
#define TC_ACT_UNSPEC (-1)

struct stats {
    __u64 rx_bytes;
    __u64 tx_bytes;
};

// IPv4 addresses are stored as IPv4-mapped IPv6 (::ffff:a.b.c.d),
// so one set of maps serves both families.
struct ip_addr {
    __u8 b[16];
};

struct lpm_key {
    __u32 prefixlen;
    __u8 addr[16];
};

// Cumulative per-CPU totals; user space turns them into per-scrape deltas.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __type(key, struct ip_addr);
    __type(value, struct stats);
    __uint(max_entries, 65536);
} traffic_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_key);
    __type(value, __u32);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} monitored_subnets SEC(".maps");

// Peers inside these subnets are internal/switched traffic and are not counted.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_key);
    __type(value, __u32);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} excluded_subnets SEC(".maps");

// Packets not counted because traffic_map was full.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} dropped_packets SEC(".maps");

static __always_inline void map_ipv4(struct ip_addr *dst, __be32 v4) {
    __builtin_memset(dst, 0, sizeof(*dst));
    dst->b[10] = 0xff;
    dst->b[11] = 0xff;
    __builtin_memcpy(&dst->b[12], &v4, sizeof(v4));
}

static __always_inline int in_subnets(void *trie, const struct ip_addr *ip) {
    struct lpm_key key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, ip->b, sizeof(key.addr));
    return bpf_map_lookup_elem(trie, &key) != 0;
}

// Bytes on the wire. With GSO/GRO one skb stands for gso_segs packets, but
// skb->len holds the headers only once, so add them back.
static __always_inline __u64 wire_bytes(struct __sk_buff *skb, void *data,
                                        void *data_end, void *l4, __u8 proto) {
    __u64 len = skb->len;
    __u32 segs = skb->gso_segs;
    __u32 gso_size = skb->gso_size;
    __u64 hdr_len;

    if (!gso_size)
        return len;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return len;
        hdr_len = (l4 - data) + tcp->doff * 4;
    } else if (proto == IPPROTO_UDP) {
        hdr_len = (l4 - data) + sizeof(struct udphdr);
    } else {
        return len;
    }

    // Packets from a VM (virtio) arrive with gso_segs == 0: derive the count.
    if (!segs && len > hdr_len)
        segs = ((__u32)(len - hdr_len) + gso_size - 1) / gso_size;
    if (segs <= 1)
        return len;
    return len + (segs - 1) * hdr_len;
}

static __always_inline void account(const struct ip_addr *user, __u64 bytes, int is_egress) {
    struct stats *val = bpf_map_lookup_elem(&traffic_map, user);
    if (!val) {
        struct stats zero = {};
        bpf_map_update_elem(&traffic_map, user, &zero, BPF_NOEXIST);
        val = bpf_map_lookup_elem(&traffic_map, user);
    }
    if (!val) {
        __u32 idx = 0;
        __u64 *drops = bpf_map_lookup_elem(&dropped_packets, &idx);
        if (drops)
            *drops += 1;
        return;
    }
    // Per-CPU value: no other CPU writes to it.
    if (is_egress)
        val->tx_bytes += bytes;
    else
        val->rx_bytes += bytes;
}

static __always_inline int process_packet(struct __sk_buff *skb, int is_egress) {
    void *data_end = (void *)(long)skb->data_end;
    void *data     = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;

    __be16 eth_proto = eth->h_proto;
    void *l3 = eth + 1;

    // VLAN / QinQ tags that are still inside the packet bytes.
    for (int i = 0; i < 2; i++) {
        if (eth_proto != bpf_htons(ETH_P_8021Q) && eth_proto != bpf_htons(ETH_P_8021AD))
            break;
        struct vlan_hdr *vlan = l3;
        if ((void *)(vlan + 1) > data_end)
            return TC_ACT_UNSPEC;
        eth_proto = vlan->h_vlan_encapsulated_proto;
        l3 = vlan + 1;
    }

    struct ip_addr src, dst;
    void *l4;
    __u8 l4_proto;

    if (eth_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3;
        if ((void *)(ip + 1) > data_end || ip->ihl < 5)
            return TC_ACT_UNSPEC;
        map_ipv4(&src, ip->saddr);
        map_ipv4(&dst, ip->daddr);
        l4 = l3 + ip->ihl * 4;
        l4_proto = ip->protocol;
    } else if (eth_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > data_end)
            return TC_ACT_UNSPEC;
        __builtin_memcpy(src.b, &ip6->saddr, sizeof(src.b));
        __builtin_memcpy(dst.b, &ip6->daddr, sizeof(dst.b));
        l4 = ip6 + 1;
        l4_proto = ip6->nexthdr;
    } else {
        return TC_ACT_UNSPEC;
    }

    const struct ip_addr *user = is_egress ? &src : &dst;
    const struct ip_addr *peer = is_egress ? &dst : &src;

    if (!in_subnets(&monitored_subnets, user) || in_subnets(&excluded_subnets, peer))
        return TC_ACT_UNSPEC;

    account(user, wire_bytes(skb, data, data_end, l4, l4_proto), is_egress);
    return TC_ACT_UNSPEC;
}

SEC("tc")
int count_ingress(struct __sk_buff *skb) {
    return process_packet(skb, 0);
}

SEC("tc")
int count_egress(struct __sk_buff *skb) {
    return process_packet(skb, 1);
}
