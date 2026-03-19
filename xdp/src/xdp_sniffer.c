#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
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
SEC("xdp")
int xdp_sniff(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end){
        return XDP_PASS;
    }
   
    // Check MAC blocking
    struct mac_key_t mac_key = {};
    __builtin_memcpy(mac_key.addr, eth->h_source, 6);
    if (bpf_map_lookup_elem(&blocked_macs, &mac_key)) {
        // We only know MAC here; keep src_ip as 0.
        struct dropped_event_t *d = bpf_ringbuf_reserve(
            &dropped_events, sizeof(struct dropped_event_t), 0);
        if (d) {
            d->ts_ns = bpf_ktime_get_ns();
            d->src_ip = 0;
            bpf_ringbuf_submit(d, 0);
        }
        return XDP_DROP;
    }


    // Handle ARP packets separately
    if(eth->h_proto == __constant_htons(ETH_P_ARP))
    {
        struct arphdr *arph = (void *)(eth + 1);
        if ((void *)(arph + 1) > data_end)
            return XDP_PASS;
        
            
        // Only handle Ethernet + IPv4 ARP packets (hardware type 1, protocol type 0x0800)
        if (arph->ar_hrd != __constant_htons(ARPHRD_ETHER) || 
            arph->ar_pro != __constant_htons(ETH_P_IP) ||
            arph->ar_hln != 6 || arph->ar_pln != 4) {
            return XDP_PASS;
        }

        // Parse ARP payload (sender/target IP and MAC)
        void *arp_data = (void *)(arph + 1);
        void *arp_data_end = (void *)arp_data + (2 * 6 + 2 * 4); // 2 MACs + 2 IPs
        if (arp_data_end > data_end)
            return XDP_PASS;


        // Reserve space in ring buffer
        struct event_t *e = bpf_ringbuf_reserve(&events, sizeof(struct event_t), 0);
        if (!e)
            return XDP_PASS;

        
        // Initialize event
        e->src_ip = 0;
        e->dst_ip = 0;
        e->src_port = 0;
        e->dst_port = 0;
        e->protocol = 0;
        e->eth_type = eth->h_proto;
        e->arp_opcode = arph->ar_op;
        
        // Extract ARP data (sender MAC, sender IP, target MAC, target IP)
        __builtin_memcpy(e->arp_sender_mac, arp_data, 6);
        __builtin_memcpy(&e->arp_sender_ip, (void *)arp_data + 6, 4);
        __builtin_memcpy(e->arp_target_mac, (void *)arp_data + 10, 6);
        __builtin_memcpy(&e->arp_target_ip, (void *)arp_data + 16, 4);
        
        // Check if sender IP is blocked
        __u32 arp_ip = e->arp_sender_ip;
        __u8 *blocked_ip = bpf_map_lookup_elem(&blocked_ips, &arp_ip);  
        if (blocked_ip) {
            struct dropped_event_t *d = bpf_ringbuf_reserve(
                &dropped_events, sizeof(struct dropped_event_t), 0);
            if (d) {
                d->ts_ns = bpf_ktime_get_ns();
                d->src_ip = e->arp_sender_ip; // already network byte order
                bpf_ringbuf_submit(d, 0);
            }
            bpf_ringbuf_discard(e, 0);
            return XDP_DROP;
        }
        
        bpf_ringbuf_submit(e, 0);
        return XDP_PASS;
    }
    else if (eth->h_proto != __constant_htons(ETH_P_IP))
    {
        return XDP_PASS;
    }

    // Parse IP
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    // Check IP
    __u32 src_ip = iph->saddr;
    __u8 *blocked_ip = bpf_map_lookup_elem(&blocked_ips, &src_ip);
    if (blocked_ip) {
        // drop immediately if blocked

        //print function that prints to sudo cat /sys/kernel/debug/tracing/trace_pipe
        //bpf_printk("Dropping packet from IP: %pI4\n", &iph->saddr);
        struct dropped_event_t *d = bpf_ringbuf_reserve(
            &dropped_events, sizeof(struct dropped_event_t), 0);
        if (d) {
            d->ts_ns = bpf_ktime_get_ns();
            d->src_ip = iph->saddr; // network byte order
            bpf_ringbuf_submit(d, 0);
        }
        return XDP_DROP;
    }


    
    // --- Start Ring Buffer Handling ---

    // Reserve space in ring buffer for the incoming packet 
    struct event_t *e = bpf_ringbuf_reserve(&events, sizeof(struct event_t), 0);
    if (!e)
        return XDP_PASS;

    // Fill base event data
    e->src_ip = iph->saddr;
    e->dst_ip = iph->daddr;
    e->protocol = iph->protocol;
    e->src_port = 0; // Initialize ports to 0
    e->dst_port = 0;
    __builtin_memcpy(e->src_mac, eth->h_source, 6);
    __builtin_memcpy(e->dst_mac, eth->h_dest, 6);
    e->eth_type = eth->h_proto;
    // Initialize ARP fields to zero for IP packets
    e->arp_sender_ip = 0;
    e->arp_target_ip = 0;
    __builtin_memset(e->arp_sender_mac, 0, 6);
    __builtin_memset(e->arp_target_mac, 0, 6);
    e->arp_opcode = 0;
    
    // Parse TCP/UDP ports
    if (iph->protocol == IPPROTO_TCP) 
    {
        // Calculate the address of the TCP header
        struct tcphdr *tcp = (void *)iph + (iph->ihl * 4);
        void *tcp_end = (void *)tcp + sizeof(struct tcphdr);

        // Explicitly check if the entire standard TCP header (20 bytes) fits
        if (tcp_end <= data_end) 
        {
            e->src_port = tcp->source;
            e->dst_port = tcp->dest;

            // check if port is blocked
            __u16 dport = tcp->dest;
            if (bpf_map_lookup_elem(&blocked_ports, &dport))
            {
                // we could add a dropped packet into a dedicated map before we drop it so we could keep 
                // track of those packets and display them in the gui.
                struct dropped_event_t *d = bpf_ringbuf_reserve(
                    &dropped_events, sizeof(struct dropped_event_t), 0);
                if (d) {
                    d->ts_ns = bpf_ktime_get_ns();
                    d->src_ip = iph->saddr; // network byte order
                    bpf_ringbuf_submit(d, 0);
                }
                bpf_ringbuf_discard(e, 0);  // MUST discard on XDP_DROP
                return XDP_DROP;
            }
            
            // Successfully processed, submit and pass
            bpf_ringbuf_submit(e, 0);
            return XDP_PASS;
        } else {
            // Header is incomplete, discard the reservation and pass
            bpf_ringbuf_discard(e, 0);
            return XDP_PASS;
        }

    } else if (iph->protocol == IPPROTO_UDP) 
    {
        struct udphdr *udp = (void *)iph + (iph->ihl * 4);
        void *udp_end = (void *)udp + sizeof(struct udphdr);
        
        // Explicitly check if the entire standard UDP header (8 bytes) fits
        if (udp_end <= data_end) {
            e->src_port = udp->source;
            e->dst_port = udp->dest;
            
            __u16 dport = udp->dest;
            if (bpf_map_lookup_elem(&blocked_ports, &dport))
            {
                struct dropped_event_t *d = bpf_ringbuf_reserve(
                    &dropped_events, sizeof(struct dropped_event_t), 0);
                if (d) {
                    d->ts_ns = bpf_ktime_get_ns();
                    d->src_ip = iph->saddr; // network byte order
                    bpf_ringbuf_submit(d, 0);
                }
                bpf_ringbuf_discard(e, 0);  // MUST discard on XDP_DROP
                return XDP_DROP;
            }

            // Successfully processed, submit and pass
            bpf_ringbuf_submit(e, 0);
            return XDP_PASS;
        } else {
            // Header is incomplete, discard the reservation and pass
            bpf_ringbuf_discard(e, 0);
            return XDP_PASS;
        }

    } else {
        // Protocol is neither TCP nor UDP (e.g., ICMP), so we discard the buffer 
        // as we couldn't fill port information.
        bpf_ringbuf_discard(e, 0);
        return XDP_PASS;
    }
}

char _license[] SEC("license") = "GPL";