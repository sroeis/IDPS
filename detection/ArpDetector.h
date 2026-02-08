#pragma once
#include <string>
#include <map>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include "../xdp/src/Packet.h"
#include "../alerts/AlertManager.h"
#include "../database/DatabaseManager.h"

// Use the same constants as Packet.h
#define ETH_P_ARP 0x0806

class ArpDetector {
public:
    ArpDetector(DatabaseManager& db);
    
    // Process ARP packet and detect spoofing
    void ProcessArpPacket(const Packet& packet);
    
    // Get current ARP table (for debugging/monitoring)
    std::map<std::string, std::string> GetArpTable() const;

private:
    DatabaseManager& db_;
    
    // IP -> MAC mapping (what we believe is correct)
    std::unordered_map<std::string, std::string> arp_table_;
    
    // Track suspicious activity per IP
    struct SuspiciousActivity {
        int conflict_count = 0;
        std::chrono::steady_clock::time_point first_seen;
        std::chrono::steady_clock::time_point last_seen;
    };
    std::unordered_map<std::string, SuspiciousActivity> suspicious_ips_;
    
    mutable std::mutex arp_table_mutex_;
    
    // Detection thresholds
    static constexpr int MAX_CONFLICTS_BEFORE_ALERT = 3;
    static constexpr int MAX_CONFLICTS_BEFORE_BLOCK = 5;
    static constexpr int CONFLICT_WINDOW_SECONDS = 60;
    
    // Detection methods
    bool DetectArpSpoofing(const Packet& packet);
    void HandleArpSpoofing(const Packet& packet, const std::string& conflicting_mac);
    void UpdateArpTable(const std::string& ip, const std::string& mac);
    bool IsValidArpReply(const Packet& packet);
};
