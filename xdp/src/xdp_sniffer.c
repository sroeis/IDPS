#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/if_arp.h>
#include "Event.h"



// Define a hash map to store blocked IPs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);      // IPv4 address in network byte order
    __type(value, __u8);     // boolean or small reason code
} blocked_ips SEC(".maps");

struct mac_key_t {
    __u8 addr[6];
};

// Define a hash map to store blocked MACs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct mac_key_t);// MAC address
    __type(value, __u8);
} blocked_macs SEC(".maps");

// Define a hash map to store blocked ports
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u16);     // Port number in network byte order
    __type(value, __u8);     // boolean or small reason code
} blocked_ports SEC(".maps");


// Minimal dropped packet stream to user-space
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);   // ~1MB
} dropped_events SEC(".maps");



// Define a ring buffer map to send events to user space
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);   // ~16MB
} events SEC(".maps");

// XDP program to sniff packets
static __always_inline void emit_dropped_event(__u32 src_ip, const unsigned char* src_mac)
{
    struct dropped_event_t* d = bpf_ringbuf_reserve(&dropped_events, sizeof(struct dropped_event_t), 0);
    if (!d) {
        return;
    }

    d->ts_ns = bpf_ktime_get_ns();
    d->src_ip = src_ip;
    if (src_mac) {
        __builtin_memcpy(d->src_mac, src_mac, 6);
    } else {
        __builtin_memset(d->src_mac, 0, 6);
    }
    bpf_ringbuf_submit(d, 0);
}

static __always_inline void init_common_event(struct event_t* e, struct ethhdr* eth)
{
    e->ts_ns = bpf_ktime_get_ns();
    e->src_ip = 0;
    e->dst_ip = 0;
    e->src_port = 0;
    e->dst_port = 0;
    __builtin_memcpy(e->src_mac, eth->h_source, 6);
    __builtin_memcpy(e->dst_mac, eth->h_dest, 6);
    e->protocol = 0;
    e->eth_type = eth->h_proto;
    e->tcp_flags = 0;
    e->ttl = 0;
    e->ip_total_length = 0;
    e->udp_length = 0;
    e->payload_len = 0;
    __builtin_memset(e->payload, 0, sizeof(e->payload));
    e->arp_sender_ip = 0;
    e->arp_target_ip = 0;
    __builtin_memset(e->arp_sender_mac, 0, 6);
    __builtin_memset(e->arp_target_mac, 0, 6);
    e->arp_opcode = 0;
}

static __always_inline void copy_payload_snapshot(struct event_t* e, const unsigned char* payload, void* data_end)
{
#pragma unroll
    for (int i = 0; i < EVENT_PAYLOAD_BYTES; ++i) {
        if ((void*)(payload + i + 1) > data_end) {
            break;
        }
        e->payload[i] = payload[i];
        e->payload_len = i + 1;
    }
}

SEC("xdp")
int xdp_sniff(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    // Check MAC blocking
    struct mac_key_t mac_key = {};
    __builtin_memcpy(mac_key.addr, eth->h_source, 6);
    if (bpf_map_lookup_elem(&blocked_macs, &mac_key)) {
        emit_dropped_event(0, eth->h_source);
        return XDP_DROP;
    }


    // Handle ARP packets separately
    if(eth->h_proto == __constant_htons(ETH_P_ARP))
    {
        struct arphdr *arph = (void *)(eth + 1);
        if ((void *)(arph + 1) > data_end) {
            return XDP_PASS;
        }

        // Only handle Ethernet + IPv4 ARP packets (hardware type 1, protocol type 0x0800)
        if (arph->ar_hrd != __constant_htons(ARPHRD_ETHER) ||
            arph->ar_pro != __constant_htons(ETH_P_IP) ||
            arph->ar_hln != 6 || arph->ar_pln != 4) {
            return XDP_PASS;
        }

        // Parse ARP payload (sender/target IP and MAC)
        void *arp_data = (void *)(arph + 1);
