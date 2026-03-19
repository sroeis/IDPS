#include "xdp_loader.h"
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <iostream>
#include <vector>
#include <optional>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/resource.h>
#include <cstring>

std::atomic<bool> stop_thread(false);

// -------------------- Constructor / Destructor --------------------
XdpLoader::XdpLoader(DatabaseManager& db)
    : db_(db),
      engine_(db),    
      blockedip_map_fd_(-1),
      blockedMAC_map_fd_(-1),
      blockedport_map_fd_(-1),
      dropped_events_map_fd_(-1)
{
}

XdpLoader::~XdpLoader() {
    // Cleanup if needed (detach XDP, free ring buffer)
}


// -------------------- Ring Buffer Callback --------------------
int XdpLoader::handleEvent(void* ctx, void* data, size_t len) 
{
    if (!ctx) return -1;

    XdpLoader* self = reinterpret_cast<XdpLoader*>(ctx);

    if (len < sizeof(event_t)) return -1;

    event_t* e = reinterpret_cast<event_t*>(data);
    Packet pkt = Packet::from_event(*e);

    // Optional logging for visibility
    std::cout << "Parsed packet: " << pkt.to_string() << std::endl;

    // Process packet through signature engine
    self->engine_.Proccess(pkt);

    // Store event in thread-safe vector
    std::lock_guard<std::mutex> lg(self->events_mtx_);
    if (self->events_.size() >= MAX_EVENTS) self->events_.erase(self->events_.begin());
    self->events_.push_back(std::move(pkt));

    return 0;
}

int XdpLoader::handleDroppedEvent(void* ctx, void* data, size_t len)
{
    if (!ctx) return -1;

    XdpLoader* self = reinterpret_cast<XdpLoader*>(ctx);

    if (len < sizeof(dropped_event_t)) return -1;

    const dropped_event_t* d = reinterpret_cast<dropped_event_t*>(data);

    // Convert IPv4 src_ip from network byte order to presentation string.
    in_addr addr{};
    addr.s_addr = d->src_ip;
    char ip_buf[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf))) {
        strncpy(ip_buf, "0.0.0.0", sizeof(ip_buf));
        ip_buf[sizeof(ip_buf) - 1] = '\0';
    }

    self->db_.addDroppedPacket(std::string(ip_buf));
    return 0;
}


void XdpLoader::block() {

    if (blockedip_map_fd_ < 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    // get the IPs to block from the database or rules file
    for (auto& ip : db_.get_ips_to_block())
    {
        uint32_t ip_net;
        inet_pton(AF_INET, ip.c_str(), &ip_net);
        uint8_t val = 1;

        if (bpf_map_update_elem(blockedip_map_fd_, &ip_net, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    // get the MACs to block from the database or rules file
    for (auto& mac : db_.get_macs_to_block()) 
    {
        unsigned char mac_bytes[6];
        sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
            &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
            &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]);
        uint8_t val = 1;

        if (bpf_map_update_elem(blockedMAC_map_fd_, mac_bytes, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    // get the ports to block from the database or rules file
    for (const auto& port : db_.get_ports_to_block()) 
    {   
        uint16_t p = htons(port);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedport_map_fd_, &p, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

}


//run example : UnBlock(obj, "192.168.1.20", "aa:bb:cc:dd:ee:ff", 443);
//unblock only a mac UnBlock(obj, std::nullopt, "00:11:22:33:44:55", std::nullopt);
//unblock only a port UnBlock(obj, std::nullopt, std::nullopt, 22);
void XdpLoader::unblock(std::optional<std::string> ip,
                        std::optional<std::string> mac,
                        std::optional<uint16_t> port)
{
    // TODO: delete the entries from the dataase
    if (blockedip_map_fd_< 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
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

            if (bpf_map_delete_elem(blockedip_map_fd_, &addr.s_addr) != 0) 
            {
                std::cerr << "Failed to delete IP from blocked_ips" << std::endl;
            } 
            else
            {
                std::cout << "Unblocked IP: " << *ip << std::endl;
            }

            if(!db_.removeBlock(BLOCK_TYPE_IP, *ip))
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

            if (bpf_map_delete_elem(blockedMAC_map_fd_, &key) != 0) 
            {
                std::cerr << "Failed to delete MAC from blocked_macs" << std::endl;
            }
            else
            {
                std::cout << "Unblocked MAC: " << *mac << std::endl;
            }
            if(!db_.removeBlock(BLOCK_TYPE_MAC, *mac))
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

        if (bpf_map_delete_elem(blockedport_map_fd_, &p) != 0)
        {
            std::cerr << "Failed to delete port from blocked_ports" << std::endl;
        }
        else
        {
            std::cout << "Unblocked port: " << *port << std::endl;
        }
        if(!db_.removeBlock(BLOCK_TYPE_PORT, std::to_string(*port)))
        {
            std::cerr << "Failed to remove port from database: " << *port << std::endl;
        }
        else
        {
            std::cout << "Removed port from database: " << *port << std::endl;
        }
    }
}

std::string XdpLoader::selectInterface()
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
            std::cout << "Interface " << i <<": " << ifa->ifa_name << std::endl;
            interfaces.push_back(ifa->ifa_name);
            i++;
        }
    }
    int choice;
    std::cout << "Choose an interface by number: ";
    std::cin >> choice; 
    choice--;

    freeifaddrs(ifaddr);

    if (choice >= 0 && choice < static_cast<int>(interfaces.size())) {
        std::cout << "You chose: " << interfaces[choice] << std::endl;
        return interfaces[choice];
    } else {
        std::cout << "Invalid choice." << std::endl;
        return "";
    }

}

// -------------------- Handle DB Notifications --------------------
void XdpLoader::handleBlacklistEvent(std::string& payload) {
    std::string msg(payload);
    auto p1 = msg.find(':');
    auto p2 = msg.find(':', p1 + 1);

    std::string action = msg.substr(0, p1);        
    std::string type   = msg.substr(p1 + 1, p2 - p1 - 1);
    std::string value  = msg.substr(p2 + 1);

    if (action == "ADD") {
        block();
    } else if (action == "DEL") {
        unblock(
            type == "ip" ? std::optional<std::string>(value) : std::nullopt,
            type == "mac" ? std::optional<std::string>(value) : std::nullopt,
            type == "port" ? std::optional<uint16_t>(static_cast<uint16_t>(std::stoi(value))) : std::nullopt
        );
    }
}

void XdpLoader::handleSignaturesEvent(std::string &payload)
{
    // Reload signatures from DB into the signature engine.
    // The actual payload isn't used; the trigger fires on any change.
    (void)payload;
    engine_.LoadSignatures();
}

bool XdpLoader::clearMaps()
{

    if (blockedip_map_fd_< 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return false;
    }

    while(bpf_map_get_next_key(blockedip_map_fd_, nullptr, nullptr) == 0)
    {
        uint32_t key;
        if(bpf_map_get_next_key(blockedip_map_fd_, nullptr, &key) == 0)
        {
            bpf_map_delete_elem(blockedip_map_fd_, &key);
        }
    }

    while(bpf_map_get_next_key(blockedMAC_map_fd_, nullptr, nullptr) == 0)
    {
        mac_key_t key;
        if(bpf_map_get_next_key(blockedMAC_map_fd_, nullptr, &key) == 0)
        {
            bpf_map_delete_elem(blockedMAC_map_fd_, &key);
        }
    }
    
    while(bpf_map_get_next_key(blockedport_map_fd_, nullptr, nullptr) == 0)
    {
        uint16_t key;
        if(bpf_map_get_next_key(blockedport_map_fd_, nullptr, &key) == 0)
        {
            bpf_map_delete_elem(blockedport_map_fd_, &key);
        }
    }

    return true;
}

void XdpLoader::listenForNotifications() 
{
    // Passing a lambda as the callback
    // need to check listen is successful here
    db_.listen_BlackList([this](std::string payload) 
    {
        this->handleBlacklistEvent(payload); 
    });

    db_.listen_Signatures([this](std::string payload)
    {
        this->handleSignaturesEvent(payload);
    });

}

void XdpLoader::dbRefreshLoop()
{
    const std::chrono::minutes interval(10); // 10 minutes
    bool worked = false;
    while(!stop_thread)
    {
        worked = clearMaps();
        if(worked)
        {
            block();
        }
        else
        {
            std::cerr << "Failed to clear maps during refresh" <<std::endl;
        }
        std::this_thread::sleep_for(interval);
    }
}

int XdpLoader::load()
{
    // Load signatures (this will be called on DB notification)
    // For now signatures are loaded in constructor
    // TODO: add a listener for signature updates

    // choose a  interface
    const std::string iface_name = selectInterface();
    if (iface_name.empty()) return 1;



    // load BPF object and maps 
    //handle exceptions
    struct bpf_object *obj = nullptr;    
    try
    {
        obj = bpf_object__open_file("xdp/src/xdp_sniffer.o", NULL);
        bpf_object__load(obj);

        blockedip_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
        blockedMAC_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_macs");
        blockedport_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_ports");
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




    // block IPs, MACs, Ports from database
    block();

    // start listening for DB notifications in separate thread
    std::thread(&XdpLoader::listenForNotifications, this).detach();

    std::thread(&XdpLoader::dbRefreshLoop, this).detach();
    
    // get program
    struct bpf_program *prog = bpf_object__find_program_by_title(obj, "xdp");

    // attach the program to the interface
    int ifindex = if_nametoindex(iface_name.c_str());
    struct bpf_link *link = bpf_program__attach_xdp(prog, ifindex);
    if (!link) {
        int err = -errno;
        std::cerr << "Failed to attach XDP program: " << strerror(-err) << std::endl;
        return 1;
    }
    
    // get ring buffer map
    int events_map_fd = bpf_object__find_map_fd_by_name(obj, "events");
    dropped_events_map_fd_ = bpf_object__find_map_fd_by_name(obj, "dropped_events");

    struct ring_buffer *rb_events = ring_buffer__new(events_map_fd, XdpLoader::handleEvent, this, nullptr);
    struct ring_buffer *rb_dropped = ring_buffer__new(dropped_events_map_fd_, XdpLoader::handleDroppedEvent, this, nullptr);

    std::cout << "XDP sniffer running..." << std::endl;

    while (true) {
        ring_buffer__poll(rb_events, 100);  // blocking wait (consumes events)
        ring_buffer__poll(rb_dropped, 0);    // best-effort drain for dropped events
    }
    return 0;
}



