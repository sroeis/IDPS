#pragma once
#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include "ArpDetector.h"
#include "DetectionTypes.h"
#include "DhcpDetector.h"
#include "DnsDetector.h"
#include "DoSDetector.h"
#include "EvilTwinDetector.h"
#include "IpDetector.h"
#include "Signature.h"
#include "../alerts/AlertManager.h"
#include "../database/DatabaseManager.h"
#include "../xdp/src/Packet.h"

enum AttackId
{
    ATTACK_ARP_SPOOFING = 1,
    ATTACK_EVIL_TWIN = 2,
    ATTACK_IP_SPOOFING = 3,
    ATTACK_DNS_SPOOFING = 4,
    ATTACK_DHCP_SPOOFING = 5,
    ATTACK_DOS_SYN_FLOOD = 6,
    ATTACK_TRAFFIC_SPIKE = 7
};

class SignatureEngine
{
public:
    explicit SignatureEngine(DatabaseManager& db);
    void LoadSignatures();
    void SetInterface(const std::string& interface_name);
    void Proccess(Packet& packet);
    void Tick();
    void HandleTrafficSpike(
        int total_packets,
        const std::optional<std::string>& top_source_ip,
        const std::chrono::system_clock::time_point& bucket_start);

private:
    DatabaseManager& db_;
    DetectionContext context_;
    ArpDetector arp_detector_;
    DnsDetector dns_detector_;
    DhcpDetector dhcp_detector_;
    DoSDetector dos_detector_;
    IpDetector ip_detector_;
    EvilTwinDetector evil_twin_detector_;

    std::map<int, Signature> signatures_;
    std::mutex signatures_mutex_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> cooldowns_;

    std::chrono::steady_clock::time_point next_signature_refresh_{};
    std::chrono::steady_clock::time_point next_network_refresh_{};
    std::chrono::steady_clock::time_point next_wifi_refresh_{};
    double traffic_ewma_ = 0.0;
    bool traffic_ewma_initialized_ = false;

    std::optional<Signature> GetSignature(int id);
    void HandleFinding(const Finding& finding, const Signature& sig);
    void HandleFindings(const std::vector<Finding>& findings, const Signature& sig);
    void RefreshNetworkSnapshot();
    void RefreshWifiObservations();
    void PersistNetworkBaseline() const;
};
