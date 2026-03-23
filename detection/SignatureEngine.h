#pragma once
#include <chrono>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include "../alerts/AlertManager.h"
#include "../database/DatabaseManager.h"
#include "../xdp/src/Packet.h"
#include "ArpDetector.h"
#include "netinet/in.h"

enum AttackId
{
    ATTACK_ARP_SPOOFING = 1,
    ATTACK_EVIL_TWIN = 2,
    ATTACK_IP_SPOOFING = 3,
    ATTACK_DNS_HIJACKING = 4,
    ATTACK_DHCP_SPOOFING = 5,
    ATTACK_DOS_SYN_FLOOD = 6,
    ATTACK_TRAFFIC_SPIKE = 7
};

class SignatureEngine
{
public:
    explicit SignatureEngine(DatabaseManager& db);
    void LoadSignatures();
    void Proccess(Packet& packet);

private:
    DatabaseManager& db_;
    ArpDetector arp_detector_;

    struct Signature
    {
        int id;
        std::string name;
      std::string protocol;  // "TCP", "UDP", "ICMP", "ARP", or empty for all
        bool isEnabled;
      std::string action;    // "ALERT", "BLOCK", "DROP", "LOG"
        int threshold_count;
        int threshold_window_seconds;
    };

    std::map<int, Signature> signatures_;
    std::mutex signatures_mutex_;

  // Track events for threshold-based detection (e.g., SYN flood)
    struct EventTracker {
        std::vector<std::chrono::steady_clock::time_point> timestamps;
        std::mutex mutex;
    };

  std::unordered_map<std::string, EventTracker> event_trackers_;  // Key: "IP:port" or "IP"
    std::mutex trackers_mutex_;

    bool DoesSignatureExist(int id);
    bool MatchProtocol(const Signature& sig, const Packet& packet);

  // Detection methods for different attack types
    void DetectSynFlood(const Packet& packet, const Signature& sig);
    void DetectDnsHijacking(const Packet& packet, const Signature& sig);
    void DetectIpSpoofing(const Packet& packet, const Signature& sig);
    void TakeAction(
        const Signature& sig,
        const std::optional<std::string>& attacker_ip,
        const std::optional<std::string>& attacker_mac,
        const std::string& message);
    bool CheckThreshold(const std::string& key, int threshold_count, int window_seconds);
    void RecordEvent(const std::string& key);
};
