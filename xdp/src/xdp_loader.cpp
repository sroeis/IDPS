#include <bpf/libbpf.h>
#include <iostream>
#include <vector>
#include <arpa/inet.h>
#include <ifaddrs.h>


int blockedip_map_fd;
int blockedMAC_map_fd;
int blockedport_map_fd;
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

void Block(struct bpf_object* obj)
{
    blockedip_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
    blockedMAC_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_macs");
    blockedport_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ports");

    if (blockedip_map_fd < 0 || blockedMAC_map_fd < 0 || blockedport_map_fd < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    // get the IPs to block from the database or rules file
    for (auto& ip : get_ips_to_block())
    {
        uint32_t ip_net;
        inet_pton(AF_INET, ip.c_str(), &ip_net);
        uint8_t val = 1;

        if (bpf_map_update_elem(blockedip_map_fd, &ip_net, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    // get the MACs to block from the database or rules file
    for (auto& mac : get_macs_to_block()) 
    {
        unsigned char mac_bytes[6];
        sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
            &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
            &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]);
        uint8_t val = 1;

        if (bpf_map_update_elem(blockedMAC_map_fd, mac_bytes, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    // get the ports to block from the database or rules file
    for (const auto& port : get_ports_to_block()) 
    {   
        uint16_t p = htons(port);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedport_map_fd, &p, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    return 0;
}

void UnBlock(struct bpf_object* obj,int ip, int mac, int port)
{
    if(blockedip_map_fd < 0)
    {
        Block(obj);
    }

    if(ip)
    {
        in_addr addr;
        inet_pton(AF_INET, ip, &addr);
        bpf_map_delete_elem(blockedip_map_fd, &addr.s_addr);
    }

    if(mac)
    {   
        unsigned char mac_bytes[6];
        sscanf(macStr, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
            &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
            &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]);

        bpf_map_delete_elem(blockedMAC_map_fd, mac_bytes);

    }

    if(port)
    {
        uint16_t p = htons(port);
        bpf_map_delete_elem(blockedport_map_fd, &p);

    }
}

std::string GetInterfaces()
{
    std::vector<std::string> interfaces;
    int i=1;
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return;
    }

    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr)
            continue;

        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET || family == AF_INET6) {
            std::cout << "Interface" << i <<": " << ifa->ifa_name << std::endl;
            interfaces.push_back(ifa->ifa_name);
            i++;
        }
    }

    std::cout << "Choose an interface by number: ";
    std::cin >> int choice; 
    choice--;

    if (choice >= 0 && choice < interfaces.size()) {
        cout << "You chose: " << interfaces[choice] << endl;
    } else {
        cout << "Invalid choice." << endl;
    }

    freeifaddrs(ifaddr);
    return interfaces[choice];
}
int main()
{
    const char *iface = GetInterfaces();// choose your interface

    struct bpf_object *obj;
    int prog_fd;
    
    obj = bpf_object__open_file("xdp_sniffer.o", nullptr);
    bpf_object__load(obj);

    Block(obj);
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
