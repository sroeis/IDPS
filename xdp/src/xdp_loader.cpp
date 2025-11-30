#include <bpf/libbpf.h>
#include <iostream>
#include <arpa/inet.h>

struct event_t {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
};

static int handle_event(void *ctx, void *data, size_t len)
{
    event_t *e = (event_t *)data;

    char src_buf[16], dst_buf[16];
    inet_ntop(AF_INET, &e->src_ip, src_buf, sizeof(src_buf));
    inet_ntop(AF_INET, &e->dst_ip, dst_buf, sizeof(dst_buf));

    std::cout << "Packet: " << src_buf << ":" << ntohs(e->src_port)
              << " -> " << dst_buf << ":" << ntohs(e->dst_port)
              << " proto=" << (int)e->protocol << std::endl;

    // Here you integrate your IDPS:
    // - signature checks
    // - anomaly logic
    // - attack classification
    // - call mitigation functions

    return 0;
}

int main()
{
    const char *iface = "eth0";  // choose your interface

    struct bpf_object *obj;
    int prog_fd;
    
    obj = bpf_object__open_file("xdp_sniffer.o", nullptr);
    bpf_object__load(obj);

    // get program
    struct bpf_program *prog = bpf_object__find_program_by_title(obj, "xdp");
    prog_fd = bpf_program__fd(prog);

    // attach to interface
    int ifindex = if_nametoindex(iface);
    bpf_xdp_attach(ifindex, prog_fd, 0, nullptr);

    // get ring buffer map
    int map_fd = bpf_object__find_map_fd_by_name(obj, "events");
    struct ring_buffer *rb = ring_buffer__new(map_fd, handle_event, nullptr, nullptr);

    std::cout << "XDP sniffer running..." << std::endl;

    while (true) {
        ring_buffer__poll(rb, 100);  // blocking wait
    }
}
