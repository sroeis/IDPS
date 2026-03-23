#include "xdp_loader.h"
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <cstring>
#include <ifaddrs.h>
#include <iostream>
#include <net/if.h>
#include <sys/resource.h>
#include "AlertManager.h"

std::atomic<bool> stop_thread(false);

namespace {
bool isZeroMac(const uint8_t mac[6])
{
    for (int i = 0; i < 6; ++i) {
        if (mac[i] != 0) return false;
    }
    return true;
}
}

XdpLoader::XdpLoader(DatabaseManager& db)
    : db_(db),
      engine_(db),
      blockedip_map_fd_(-1),
      blockedMAC_map_fd_(-1),
      blockedport_map_fd_(-1),
      dropped_events_map_fd_(-1),
      current_dropped_bucket_start_(floorToMinute(std::chrono::system_clock::now())),
      current_packet_bucket_start_(floorToMinute(std::chrono::system_clock::now()))
{
}

XdpLoader::~XdpLoader()
{
    flushStaleBuckets();
}

std::chrono::system_clock::time_point XdpLoader::floorToMinute(const std::chrono::system_clock::time_point& point) const
{
    using namespace std::chrono;
    const auto seconds_since_epoch = duration_cast<seconds>(point.time_since_epoch()).count();
    const auto floored = seconds_since_epoch - (seconds_since_epoch % 60);
    return std::chrono::system_clock::time_point(seconds(floored));
}

void XdpLoader::flushDroppedBucketsLocked()
{
    for (const auto& [_, aggregate] : dropped_bucket_counts_) {
        if (aggregate.count <= 0) {
            continue;
        }

        const long long bucket_id = db_.upsertDroppedPacketBucket(
            current_dropped_bucket_start_,
            aggregate.src_ip,
            aggregate.src_mac,
            aggregate.count);

        DatabaseManager::LogContext context;
        context.src_ip = aggregate.src_ip;
        context.src_mac = aggregate.src_mac;
        if (bucket_id > 0) {
            context.dropped_packet_bucket_id = bucket_id;
        }

        db_.createLog(
            "DROP_BUCKET",
            "Dropped " + std::to_string(aggregate.count) + " packets in minute bucket",
            context);
    }

    dropped_bucket_counts_.clear();
}

void XdpLoader::flushPacketBucketsLocked()
{
    if (packet_bucket_counts_.empty()) {
        return;
    }

    int total_packets = 0;
    for (const auto& [src_ip, count] : packet_bucket_counts_) {
        db_.upsertPacketStatsBucket(current_packet_bucket_start_, src_ip, count);
        total_packets += count;
    }

    auto spike_signature = db_.get_traffic_spike_signature();
    if (spike_signature && spike_signature->is_enabled) {
        const int threshold = spike_signature->use_dynamic_threshold
            ? db_.refresh_traffic_spike_threshold(3)
            : spike_signature->threshold_count;

        if (threshold > 0 && total_packets > threshold) {
            const std::string threshold_description = spike_signature->use_dynamic_threshold
                ? std::to_string(threshold) + " (3x average packets/minute)"
                : std::to_string(threshold) + " (static threshold)";
            const std::string message =
                "Traffic spike detected: current minute reached " + std::to_string(total_packets) +
                " packets, threshold is " + threshold_description + ".";

            const long long alert_id = db_.createAlert(
                "TRAFFIC_SPIKE",
                message,
                spike_signature->id,
                std::nullopt,
                std::nullopt,
                current_packet_bucket_start_,
                total_packets);

            DatabaseManager::LogContext context;
            if (alert_id > 0) {
                context.alert_id = alert_id;
            }
            db_.createLog("ALERT_EMITTED", message, context);

            if (spike_signature->action == "ALERT" || spike_signature->action == "BLOCK" || spike_signature->action == "DROP")
            {
                std::string alert_msg = "[ALERT] Traffic Spike Rate: " + message;
                SendAlert(alert_msg, db_);
            }
        }
    }

    packet_bucket_counts_.clear();
}

void XdpLoader::flushStaleBuckets()
{
    const auto now_bucket = floorToMinute(std::chrono::system_clock::now());

    {
        std::lock_guard<std::mutex> guard(dropped_bucket_mtx_);
        if (now_bucket != current_dropped_bucket_start_) {
            flushDroppedBucketsLocked();
            current_dropped_bucket_start_ = now_bucket;
        }
    }

    {
        std::lock_guard<std::mutex> guard(packet_bucket_mtx_);
        if (now_bucket != current_packet_bucket_start_) {
            flushPacketBucketsLocked();
            current_packet_bucket_start_ = now_bucket;
        }
    }
}

int XdpLoader::handleEvent(void* ctx, void* data, size_t len)
{
    if (!ctx || len < sizeof(event_t)) return -1;

    XdpLoader* self = reinterpret_cast<XdpLoader*>(ctx);
    self->flushStaleBuckets();

    event_t* e = reinterpret_cast<event_t*>(data);
    Packet pkt = Packet::from_event(*e);

    // Optional logging for visibility
    std::cout << "Parsed packet: " << pkt.to_string() << std::endl;

    // Process packet through signature engine
    self->engine_.Proccess(pkt);

    // Store event in thread-safe vector
    {
        std::lock_guard<std::mutex> lg(self->events_mtx_);
        if (self->events_.size() >= MAX_EVENTS) self->events_.erase(self->events_.begin());
        self->events_.push_back(pkt);
    }

    if (!pkt.src_ip.empty() && pkt.src_ip != "0.0.0.0") {
        std::lock_guard<std::mutex> guard(self->packet_bucket_mtx_);
        const auto bucket = self->floorToMinute(std::chrono::system_clock::now());
        if (bucket != self->current_packet_bucket_start_) {
            self->flushPacketBucketsLocked();
            self->current_packet_bucket_start_ = bucket;
        }
        self->packet_bucket_counts_[pkt.src_ip] += 1;
    }

    return 0;
}

int XdpLoader::handleDroppedEvent(void* ctx, void* data, size_t len)
{
    if (!ctx || len < sizeof(dropped_event_t)) return -1;

    XdpLoader* self = reinterpret_cast<XdpLoader*>(ctx);
    self->flushStaleBuckets();

    const dropped_event_t* d = reinterpret_cast<dropped_event_t*>(data);
    std::optional<std::string> src_ip;
    std::optional<std::string> src_mac;

    if (d->src_ip != 0) {
        in_addr addr{};
        addr.s_addr = d->src_ip;
        char ip_buf[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf))) {
            src_ip = std::string(ip_buf);
        }
    }

    if (!isZeroMac(d->src_mac)) {
        src_mac = Packet::mac_to_string(d->src_mac);
    }

    if (!src_ip && !src_mac) {
        return 0;
    }

    std::lock_guard<std::mutex> guard(self->dropped_bucket_mtx_);
    const auto bucket = self->floorToMinute(std::chrono::system_clock::now());
    if (bucket != self->current_dropped_bucket_start_) {
        self->flushDroppedBucketsLocked();
        self->current_dropped_bucket_start_ = bucket;
    }

    const std::string key = (src_ip ? *src_ip : std::string("-")) + "|" + (src_mac ? *src_mac : std::string("-"));
    auto& aggregate = self->dropped_bucket_counts_[key];
    aggregate.src_ip = src_ip;
    aggregate.src_mac = src_mac;
    aggregate.count += 1;
    return 0;
}

void XdpLoader::block() {
    if (blockedip_map_fd_ < 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    for (auto& ip : db_.get_ips_to_block()) {
        uint32_t ip_net;
        inet_pton(AF_INET, ip.c_str(), &ip_net);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedip_map_fd_, &ip_net, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    for (auto& mac : db_.get_macs_to_block()) {
        unsigned char mac_bytes[6];
        sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
            &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
            &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedMAC_map_fd_, mac_bytes, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }

    for (const auto& port : db_.get_ports_to_block()) {
        uint16_t p = htons(port);
        uint8_t val = 1;
        if (bpf_map_update_elem(blockedport_map_fd_, &p, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }
}

void XdpLoader::unblock(std::optional<std::string> ip, std::optional<std::string> mac, std::optional<uint16_t> port)
{
    if (blockedip_map_fd_ < 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return;
    }

    if (ip.has_value()) {
        in_addr addr{};
        if (inet_pton(AF_INET, ip->c_str(), &addr) != 1) {
            std::cerr << "Invalid IP: " << *ip << std::endl;
        } else {
            if (bpf_map_delete_elem(blockedip_map_fd_, &addr.s_addr) != 0) {
                std::cerr << "Failed to delete IP from blocked_ips" << std::endl;
            }
            if (!db_.removeBlock(BLOCK_TYPE_IP, *ip)) {
                std::cerr << "Failed to remove IP from database: " << *ip << std::endl;
            }
        }
    }

    if (mac.has_value()) {
        mac_key_t key{};
        unsigned int tmp[6];
        if (sscanf(mac->c_str(), "%x:%x:%x:%x:%x:%x",
                   &tmp[0], &tmp[1], &tmp[2],
                   &tmp[3], &tmp[4], &tmp[5]) != 6) {
            std::cerr << "Invalid MAC: " << *mac << std::endl;
        } else {
            for (int i = 0; i < 6; i++) key.addr[i] = static_cast<uint8_t>(tmp[i]);
            if (bpf_map_delete_elem(blockedMAC_map_fd_, &key) != 0) {
                std::cerr << "Failed to delete MAC from blocked_macs" << std::endl;
            }
            if (!db_.removeBlock(BLOCK_TYPE_MAC, *mac)) {
                std::cerr << "Failed to remove MAC from database: " << *mac << std::endl;
            }
        }
    }

    if (port.has_value()) {
        uint16_t p = htons(*port);
        if (bpf_map_delete_elem(blockedport_map_fd_, &p) != 0) {
            std::cerr << "Failed to delete port from blocked_ports" << std::endl;
        }
        if (!db_.removeBlock(BLOCK_TYPE_PORT, std::to_string(*port))) {
            std::cerr << "Failed to remove port from database: " << *port << std::endl;
        }
    }
}

void XdpLoader::handleBlacklistEvent(std::string& payload) {
    std::string msg(payload);
    auto p1 = msg.find(':');
    auto p2 = msg.find(':', p1 + 1);

    std::string action = msg.substr(0, p1);
    std::string type = msg.substr(p1 + 1, p2 - p1 - 1);
    std::string value = msg.substr(p2 + 1);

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

void XdpLoader::handleSignaturesEvent(std::string& payload)
{
    // Reload signatures from DB into the signature engine.
    // The actual payload isn't used; the trigger fires on any change.
    (void)payload;
    engine_.LoadSignatures();
}

bool XdpLoader::clearMaps()
{
    if (blockedip_map_fd_ < 0 || blockedMAC_map_fd_ < 0 || blockedport_map_fd_ < 0) {
        std::cerr << "Failed to load maps" << std::endl;
        return false;
    }

    while (bpf_map_get_next_key(blockedip_map_fd_, nullptr, nullptr) == 0) {
        uint32_t key;
        if (bpf_map_get_next_key(blockedip_map_fd_, nullptr, &key) == 0) {
            bpf_map_delete_elem(blockedip_map_fd_, &key);
        }
    }

    while (bpf_map_get_next_key(blockedMAC_map_fd_, nullptr, nullptr) == 0) {
        mac_key_t key;
        if (bpf_map_get_next_key(blockedMAC_map_fd_, nullptr, &key) == 0) {
            bpf_map_delete_elem(blockedMAC_map_fd_, &key);
        }
    }

    while (bpf_map_get_next_key(blockedport_map_fd_, nullptr, nullptr) == 0) {
        uint16_t key;
        if (bpf_map_get_next_key(blockedport_map_fd_, nullptr, &key) == 0) {
            bpf_map_delete_elem(blockedport_map_fd_, &key);
        }
    }

    return true;
}

void XdpLoader::listenForNotifications()
{
    // Passing a lambda as the callback
    // need to check listen is successful here
    std::thread([this]() {
        db_.listen_BlackList([this](std::string payload) {
            this->handleBlacklistEvent(payload);
        });
    }).detach();

    std::thread([this]() {
        db_.listen_Signatures([this](std::string payload) {
            this->handleSignaturesEvent(payload);
        });
    }).detach();
}

void XdpLoader::dbRefreshLoop()
{
    auto next_refresh = std::chrono::steady_clock::now();
    while (!stop_thread) {
        if (std::chrono::steady_clock::now() >= next_refresh) {
            if (clearMaps()) {
                block();
            } else {
                std::cerr << "Failed to clear maps during refresh" << std::endl;
            }
            next_refresh = std::chrono::steady_clock::now() + std::chrono::minutes(10);
        }

        flushStaleBuckets();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

std::string XdpLoader::selectInterface()
{
    std::vector<std::string> interfaces;
    int i = 1;
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return "";
    }

    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET || family == AF_INET6) {
            std::cout << "Interface " << i << ": " << ifa->ifa_name << std::endl;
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
    }

    std::cout << "Invalid choice." << std::endl;
    return "";
}

int XdpLoader::load()
{
    // choose a  interface
    const std::string iface_name = selectInterface();
    if (iface_name.empty()) return 1;

    // load BPF object and maps
    //handle exceptions
    struct bpf_object* obj = nullptr;
    try {
        obj = bpf_object__open_file("xdp/src/xdp_sniffer.o", nullptr);
        bpf_object__load(obj);
        blockedip_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
        blockedMAC_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_macs");
        blockedport_map_fd_ = bpf_object__find_map_fd_by_name(obj, "blocked_ports");
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
    } catch (...) {
        std::cerr << "An unknown exception type was caught." << std::endl;
    }




    // block IPs, MACs, Ports from database
    block();

    // start listening for DB notifications in separate thread
    listenForNotifications();
    std::thread(&XdpLoader::dbRefreshLoop, this).detach();

    // get program
    struct bpf_program *prog = bpf_object__find_program_by_title(obj, "xdp");

    // attach the program to the interface
    int ifindex = if_nametoindex(iface_name.c_str());
    struct bpf_link* link = bpf_program__attach_xdp(prog, ifindex);
    if (!link) {
        int err = -errno;
        std::cerr << "Failed to attach XDP program: " << strerror(-err) << std::endl;
        return 1;
    }

    // get ring buffer map
    int events_map_fd = bpf_object__find_map_fd_by_name(obj, "events");
    dropped_events_map_fd_ = bpf_object__find_map_fd_by_name(obj, "dropped_events");

    struct ring_buffer* rb_events = ring_buffer__new(events_map_fd, XdpLoader::handleEvent, this, nullptr);
    struct ring_buffer* rb_dropped = ring_buffer__new(dropped_events_map_fd_, XdpLoader::handleDroppedEvent, this, nullptr);

    std::cout << "XDP sniffer running..." << std::endl;
    while (true) {
        ring_buffer__poll(rb_events, 100);
        ring_buffer__poll(rb_dropped, 0);
        flushStaleBuckets();
    }

    return 0;
}
