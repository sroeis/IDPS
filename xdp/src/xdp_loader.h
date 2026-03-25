#pragma once

#ifdef __cplusplus
#include <atomic>
#include <bpf/libbpf.h>
#include <chrono>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include "SignatureEngine.h"
#include "Packet.h"
#include "Event.h"
#include "DatabaseManager.h"

// Max number of stored events in memory
static constexpr size_t MAX_EVENTS = 10000;
extern std::atomic<bool> stop_thread;
// Structure for MAC map key
struct mac_key_t {
    __u8 addr[6];
};

class XdpLoader {
public:
    explicit XdpLoader(DatabaseManager& db);
    ~XdpLoader();

    // Load XDP program and start sniffer loop
    int load();

private:
    struct DroppedAggregate {
        std::optional<std::string> src_ip;
        std::optional<std::string> src_mac;
        int count = 0;
    };

    DatabaseManager& db_;
    SignatureEngine engine_;
    std::vector<Packet> events_;
    std::mutex events_mtx_;

    int blockedip_map_fd_;
    int blockedMAC_map_fd_;
    int blockedport_map_fd_;
    int dropped_events_map_fd_;

    std::chrono::system_clock::time_point current_dropped_bucket_start_;
    std::unordered_map<std::string, DroppedAggregate> dropped_bucket_counts_;
    std::mutex dropped_bucket_mtx_;

    std::chrono::system_clock::time_point current_packet_bucket_start_;
    std::unordered_map<std::string, int> packet_bucket_counts_;
    std::mutex packet_bucket_mtx_;

    void block();

    // Unblock specific IP/MAC/Port
    void unblock(std::optional<std::string> ip,
                 std::optional<std::string> mac,
                 std::optional<uint16_t> port);

    // Listen for DB notifications (runs in separate thread)
    void listenForNotifications();
    void dbRefreshLoop();
    void flushStaleBuckets();
    void flushDroppedBucketsLocked();
    void flushPacketBucketsLocked();
    std::chrono::system_clock::time_point floorToMinute(const std::chrono::system_clock::time_point& point) const;
    void handleBlacklistEvent(std::string& payload);
    void handleSignaturesEvent(std::string& payload);
    bool clearMaps();
    std::string selectInterface();

    static int handleEvent(void* ctx, void* data, size_t len);
    static int handleDroppedEvent(void* ctx, void* data, size_t len);
};

#endif
