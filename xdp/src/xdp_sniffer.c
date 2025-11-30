#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>

struct event_t {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8  protocol;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);   // ~16MB
} events SEC(".maps");

SEC("xdp")
int xdp_sniff(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    // Parse IP
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    struct event_t *e = bpf_ringbuf_reserve(&events, sizeof(struct event_t), 0);
    if (!e)
        return XDP_PASS;

    e->src_ip = iph->saddr;
    e->dst_ip = iph->daddr;
    e->protocol = iph->protocol;

    // Parse TCP/UDP ports
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(iph + 1);
        if ((void *)(tcp + 1) <= data_end) {
            e->src_port = tcp->source;
            e->dst_port = tcp->dest;
        }
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(iph + 1);
        if ((void *)(udp + 1) <= data_end) {
            e->src_port = udp->source;
            e->dst_port = udp->dest;
        }
    }

    bpf_ringbuf_submit(e, 0);
    return XDP_PASS;  // or XDP_DROP if you want to block
}

char _license[] SEC("license") = "GPL";
