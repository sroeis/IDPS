#pragma once

#ifdef __cplusplus
#include <string>
#include <optional>
#include <vector>
#include <mutex>
#include <thread>
#include <chrono>
#include <atomic>   
#include <bpf/libbpf.h>
#include "../detection/SignatureEngine.h"
#include "../detection/ArpDetector.h"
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
    // Constructor: store reference to DatabaseManager
    XdpLoader(DatabaseManager& db);
    ~XdpLoader();

    // Load XDP program and start sniffer loop
    int load();



private:
    DatabaseManager& db_;
    SignatureEngine engine_;
    std::vector<Packet> events_;
    std::mutex events_mtx_;

    int blockedip_map_fd_;
    int blockedMAC_map_fd_;
    int blockedport_map_fd_;
    int dropped_events_map_fd_;

    // Block IPs/MACs/Ports from DB
    void block();

    // Unblock specific IP/MAC/Port
    void unblock(std::optional<std::string> ip,
                 std::optional<std::string> mac,
                 std::optional<uint16_t> port);

    // Listen for DB notifications (runs in separate thread)
    void listenForNotifications();

    void dbRefreshLoop();

    // Helper functions
    std::string selectInterface();
    void handleBlacklistEvent(std::string& payload);
    void handleSignaturesEvent(std::string& payload);
    bool clearMaps();

    // Ring buffer callback must be static
    static int handleEvent(void* ctx, void* data, size_t len);
    static int handleDroppedEvent(void* ctx, void* data, size_t len);
};

#endif
