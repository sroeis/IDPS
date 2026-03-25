#pragma once
#include <chrono>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct Finding {
    int attack_id = 0;
    std::string alert_type;
    int confidence = 0;
    std::string message;
    std::string evidence_json = "{}";
    std::optional<std::string> src_ip;
    std::optional<std::string> src_mac;
    std::optional<std::string> dst_ip;
    std::optional<std::string> dst_mac;
    std::optional<std::string> interface_name;
    std::optional<std::string> block_ip;
    std::optional<std::string> block_mac;
};

struct ArpBinding {
    std::string ip;
    std::string mac;
    int confidence = 40;
    bool trusted = false;
    bool gateway_binding = false;
    int conflict_count = 0;
    std::chrono::steady_clock::time_point first_seen{};
    std::chrono::steady_clock::time_point last_seen{};
};

struct WifiObservation {
    std::string ssid;
    std::string bssid;
    std::string security_mode;
    int channel = 0;
    int signal = 0;
    bool in_use = false;
};

struct NetworkSnapshot {
    std::string interface_name;
    std::optional<std::string> local_ip;
    std::optional<std::string> local_mac;
    std::optional<std::string> gateway_ip;
    std::optional<std::string> gateway_mac;
    std::optional<std::string> trusted_dhcp_server;
    std::vector<std::string> trusted_dns_servers;
    int prefix_length = 0;
    std::chrono::steady_clock::time_point refreshed_at{};
};

struct DetectionContext {
    NetworkSnapshot network;
    std::unordered_map<std::string, ArpBinding> arp_bindings;
    std::vector<WifiObservation> wifi_observations;
};
