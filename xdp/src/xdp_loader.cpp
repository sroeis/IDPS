#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <iostream>
#include <vector>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <optional>
#include <net/if.h>
#include "xdp_loader.h"
#include <sys/resource.h>

int blockedip_map_fd;
int blockedMAC_map_fd;
int blockedport_map_fd;

SignatureEngine Engine;
std::vector<Packet> events;
std::mutex events_mtx;


static int handle_event(void *ctx, void *data, size_t len)
{
    if (len < sizeof(event_t)) return -1;

    event_t *e = (event_t *)data;

    //create the packet object
    Packet pkt = Packet::from_event(*e);

    // Optional logging for visibility
    std::cout << "Parsed packet: " << pkt.to_string() << std::endl;

    // Process packet through signature engine
    Engine.Proccess(pkt);


    // Store event in thread-safe vector
    std::lock_guard<std::mutex> lg(events_mtx);
    if (events.size() >= MAX_EVENTS) events.erase(events.begin()); // or use deque/circular buffer
    events.push_back(std::move(pkt));

    return 0;
}

void Block(DatabaseManager &db)
{

    if (blockedip_map_fd < 0 || blockedMAC_map_fd < 0 || blockedport_map_fd < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    // get the IPs to block from the database or rules file
    for (auto& ip : db.get_ips_to_block())
    {
        uint32_t ip_net;
        inet_pton(AF_INET, ip.c_str(), &ip_net);
        uint8_t val = 1;

        if (bpf_map_update_elem(blockedip_map_fd, &ip_net, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    // get the MACs to block from the database or rules file
    for (auto& mac : db.get_macs_to_block()) 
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
    for (const auto& port : db.get_ports_to_block()) 
    {   
        uint16_t p = htons(port);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedport_map_fd, &p, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

}


//run example : UnBlock(obj, "192.168.1.20", "aa:bb:cc:dd:ee:ff", 443);
//unblock only a mac UnBlock(obj, std::nullopt, "00:11:22:33:44:55", std::nullopt);
//unblock only a port UnBlock(obj, std::nullopt, std::nullopt, 22);
void UnBlock
(
    DatabaseManager &db,
    std::optional<std::string> ip,
    std::optional<std::string> mac,
    std::optional<uint16_t> port)
{
    // TODO: delete the entries from the dataase
    if (blockedip_map_fd < 0 || blockedMAC_map_fd < 0 || blockedport_map_fd < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    if (ip.has_value())
    {
        in_addr addr{};
        if (inet_pton(AF_INET, ip->c_str(), &addr) != 1) 
        {
            std::cerr << "Invalid IP: " << *ip << std::endl;
        }else {

            if (bpf_map_delete_elem(blockedip_map_fd, &addr.s_addr) != 0) 
            {
                std::cerr << "Failed to delete IP from blocked_ips" << std::endl;
            } 
            else
            {
                std::cout << "Unblocked IP: " << *ip << std::endl;
            }

            if(!db.removeBlock(BLOCK_TYPE_IP, *ip))
            {
                std::cerr << "Failed to remove IP from database: " << *ip << std::endl;

            }
            else
            {
                std::cout << "Removed IP from database: " << *ip << std::endl;
            }
        }
    }
    if (mac.has_value()) 
    {
        mac_key_t key{};
        unsigned int tmp[6];

        if (sscanf(mac->c_str(), "%x:%x:%x:%x:%x:%x",
                   &tmp[0], &tmp[1], &tmp[2],
                   &tmp[3], &tmp[4], &tmp[5]) != 6)
        {
            std::cerr << "Invalid MAC: " << *mac << std::endl;
        } else {
            for (int i = 0; i < 6; i++) key.addr[i] = (uint8_t)tmp[i];

            if (bpf_map_delete_elem(blockedMAC_map_fd, &key) != 0) 
            {
                std::cerr << "Failed to delete MAC from blocked_macs" << std::endl;
            }
            else
            {
                std::cout << "Unblocked MAC: " << *mac << std::endl;
            }
            if(!db.removeBlock(BLOCK_TYPE_MAC, *mac))
            {
                std::cerr << "Failed to remove MAC from database: " << *mac << std::endl;
            }
            else
            {
                std::cout << "Removed MAC from database: " << *mac << std::endl;
            }
        }
    }

    if (port.has_value()) 
    {
        uint16_t p = htons(*port);

        if (bpf_map_delete_elem(blockedport_map_fd, &p) != 0)
        {
            std::cerr << "Failed to delete port from blocked_ports" << std::endl;
        }
        else
        {
            std::cout << "Unblocked port: " << *port << std::endl;
        }
        if(!db.removeBlock(BLOCK_TYPE_PORT, std::to_string(*port)))
        {
            std::cerr << "Failed to remove port from database: " << *port << std::endl;
        }
        else
        {
            std::cout << "Removed port from database: " << *port << std::endl;
        }
    }
}

std::string GetInterfaces()
{
    std::vector<std::string> interfaces;
    int i=1;
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return "";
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
    int choice;
    std::cout << "Choose an interface by number: ";
    std::cin >> choice; 
    choice--;


    if (choice >= 0 && choice < static_cast<int>(interfaces.size())) {
        std::cout << "You chose: " << interfaces[choice] << std::endl;
    } else {
        std::cout << "Invalid choice." << std::endl;
    }

    freeifaddrs(ifaddr);
    return interfaces[choice];
}
int Load(DatabaseManager &db)
{
    const char *iface = GetInterfaces().c_str();// choose your interface
    if( iface == "")
    {
        std::cerr << "No valid interface chosen" << std::endl;
        return 1;
    }

    struct bpf_object *obj;    
    try
    {
        obj = bpf_object__open_file("xdp/src/xdp_sniffer.o", NULL);
        bpf_object__load(obj);

        blockedip_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
        blockedMAC_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_macs");
        blockedport_map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ports");
    }
    catch(const std::exception& e)
    {
        std::cout<<"-----------------------------------------------"<<std::endl;
        e.what();
    }
    catch(...)
    {
        std::cerr << "An unknown exception type was caught." << std::endl;
    }




    Block(db);
    // get program
    struct bpf_program *prog = bpf_object__find_program_by_title(obj, "xdp");
    
    // attach to interface
    int ifindex = if_nametoindex(iface);

    struct bpf_link *link = bpf_program__attach_xdp(prog, ifindex);
    if (!link) {
        int err = -errno;
        std::cerr << "Failed to attach XDP program: " << strerror(-err) << std::endl;
        return 1;
    }
    
    // get ring buffer map
    int map_fd = bpf_object__find_map_fd_by_name(obj, "events");
    struct ring_buffer *rb = ring_buffer__new(map_fd, handle_event, nullptr, nullptr);

    std::cout << "XDP sniffer running..." << std::endl;

    

    while (true) {
        ring_buffer__poll(rb, 100);  // blocking wait
    }
}



