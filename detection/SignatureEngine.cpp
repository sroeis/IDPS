#include "SignatureEngine.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <ifaddrs.h>
#include <iostream>
#include <linux/if_packet.h>
#include <net/if.h>
#include <optional>
#include <sstream>
#include "DetectionUtils.h"

namespace {
std::optional<std::string> readDefaultGateway(const std::string& interface_name)
{
    std::ifstream route_file("/proc/net/route");
    std::string line;
    std::getline(route_file, line);
    while (std::getline(route_file, line)) {
        std::istringstream iss(line);
        std::string iface;
        std::string destination;
        std::string gateway;
        if (!(iss >> iface >> destination >> gateway)) {
            continue;
        }
        if (iface != interface_name || destination != "00000000") {
            continue;
        }
        unsigned long gateway_value = std::stoul(gateway, nullptr, 16);
        in_addr addr{};
        addr.s_addr = gateway_value;
        char buf[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return std::nullopt;
}

std::optional<std::string> readArpMac(const std::string& ip)
{
    std::ifstream arp_file("/proc/net/arp");
    std::string line;
    std::getline(arp_file, line);
    while (std::getline(arp_file, line)) {
        std::istringstream iss(line);
        std::string address;
        std::string hw_type;
        std::string flags;
        std::string mac;
        std::string mask;
        std::string device;
        if (!(iss >> address >> hw_type >> flags >> mac >> mask >> device)) {
            continue;
        }
        if (address == ip) {
            return mac;
        }
    }
    return std::nullopt;
}

std::vector<std::string> readResolvers()
{
    std::vector<std::string> resolvers;
    std::ifstream resolv("/etc/resolv.conf");
    std::string key;
    std::string value;
    while (resolv >> key >> value) {
        if (key == "nameserver") {
            resolvers.push_back(value);
        }
    }
    return resolvers;
}

std::string runCommand(const std::string& command)
{
    std::string output;
    FILE* pipe = popen(command.c_str(), "r");
    if (!pipe) {
        return output;
    }

    char buffer[512];
    while (fgets(buffer, sizeof(buffer), pipe)) {
        output += buffer;
    }
    pclose(pipe);
    return output;
}

std::vector<WifiObservation> readNmcliWifi(const std::string& interface_name)
{
    std::vector<WifiObservation> observations;
    const std::string command =
        "nmcli -m multiline -f IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list ifname " +
        interface_name + " 2>/dev/null";
    std::istringstream input(runCommand(command));
    std::string line;
    WifiObservation current;
    bool has_data = false;

    auto flush_current = [&]() {
        if (!current.ssid.empty() && !current.bssid.empty()) {
            observations.push_back(current);
        }
        current = WifiObservation{};
        has_data = false;
    };

    while (std::getline(input, line)) {
        if (line.empty()) {
            if (has_data) {
                flush_current();
            }
            continue;
        }

        const auto pos = line.find(':');
        if (pos == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0, pos);
        std::string value = line.substr(pos + 1);
        while (!value.empty() && value.front() == ' ') {
            value.erase(value.begin());
        }
        has_data = true;
        if (key == "IN-USE") {
            current.in_use = value == "*";
        } else if (key == "SSID") {
            current.ssid = value;
        } else if (key == "BSSID") {
            current.bssid = value;
        } else if (key == "CHAN") {
            current.channel = value.empty() ? 0 : std::stoi(value);
        } else if (key == "SIGNAL") {
            current.signal = value.empty() ? 0 : std::stoi(value);
        } else if (key == "SECURITY") {
            current.security_mode = value;
        }
    }
    if (has_data) {
        flush_current();
    }
    return observations;
}

std::string cooldownKey(const Finding& finding)
{
    return std::to_string(finding.attack_id) + "|" +
           (finding.src_ip ? *finding.src_ip : "-") + "|" +
           (finding.src_mac ? *finding.src_mac : "-");
}
}

SignatureEngine::SignatureEngine(DatabaseManager& db) : db_(db) {
    LoadSignatures();
}

void SignatureEngine::LoadSignatures() {
    std::lock_guard<std::mutex> lock(signatures_mutex_);

    std::cout << "[SIGNATURE ENGINE] Loading signatures from database..." << std::endl;

    // Clear existing signatures
    signatures_.clear();

    // Load signatures from database
    auto db_signatures = db_.get_signatures();
    for (const auto& db_sig : db_signatures) {
        Signature sig;
        sig.id = db_sig.id;
        sig.name = db_sig.name;
        sig.protocol = db_sig.protocol;
        sig.isEnabled = db_sig.is_enabled;
        sig.useDynamicThreshold = db_sig.use_dynamic_threshold;
        sig.action = db_sig.action;
        sig.threshold_count = db_sig.threshold_count;
        sig.threshold_window_seconds = db_sig.threshold_window_seconds;
        sig.min_confidence = db_sig.min_confidence;
        sig.cooldown_seconds = db_sig.cooldown_seconds;
        signatures_[sig.id] = sig;
    }

    // If no signatures in DB, create defaults (fallback)
    if (signatures_.empty()) {
        signatures_[ATTACK_ARP_SPOOFING] = Signature{ATTACK_ARP_SPOOFING, "ARP Spoofing", "ARP", true, false, "BLOCK", 3, 60, 75, 300};
        signatures_[ATTACK_EVIL_TWIN] = Signature{ATTACK_EVIL_TWIN, "Evil Twin", "", true, false, "ALERT", 1, 60, 75, 600};
        signatures_[ATTACK_IP_SPOOFING] = Signature{ATTACK_IP_SPOOFING, "IP Spoofing", "", true, false, "BLOCK", 3, 60, 85, 300};
        signatures_[ATTACK_DNS_SPOOFING] = Signature{ATTACK_DNS_SPOOFING, "DNS Spoofing", "UDP", true, false, "ALERT", 3, 60, 80, 300};
        signatures_[ATTACK_DHCP_SPOOFING] = Signature{ATTACK_DHCP_SPOOFING, "DHCP Spoofing", "UDP", true, false, "ALERT", 2, 60, 80, 300};
        signatures_[ATTACK_DOS_SYN_FLOOD] = Signature{ATTACK_DOS_SYN_FLOOD, "SYN Flood DoS", "TCP", true, false, "BLOCK", 100, 10, 80, 180};
        signatures_[ATTACK_TRAFFIC_SPIKE] = Signature{ATTACK_TRAFFIC_SPIKE, "Traffic Spike Rate", "", true, true, "ALERT", 2000, 60, 75, 180};
    }
}

std::optional<Signature> SignatureEngine::GetSignature(int id)
{
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    auto it = signatures_.find(id);
    if (it == signatures_.end() || !it->second.isEnabled) {
        return std::nullopt;
    }
    return it->second;
}

void SignatureEngine::SetInterface(const std::string& interface_name)
{
    context_.network.interface_name = interface_name;
    RefreshNetworkSnapshot();
    RefreshWifiObservations();
    PersistNetworkBaseline();
}

void SignatureEngine::PersistNetworkBaseline() const
{
    if (context_.network.interface_name.empty()) {
        return;
    }

    DatabaseManager::NetworkBaseline baseline;
    baseline.interface_name = context_.network.interface_name;
    baseline.local_ip = context_.network.local_ip;
    baseline.local_mac = context_.network.local_mac;
    baseline.gateway_ip = context_.network.gateway_ip;
    baseline.gateway_mac = context_.network.gateway_mac;
    baseline.trusted_dns_servers = context_.network.trusted_dns_servers;
    baseline.trusted_dhcp_server = context_.network.trusted_dhcp_server;
    baseline.prefix_length = context_.network.prefix_length;
    db_.upsert_network_baseline(baseline);
}

void SignatureEngine::RefreshNetworkSnapshot()
{
    if (context_.network.interface_name.empty()) {
        return;
    }

    std::optional<std::string> local_ip;
    std::optional<std::string> local_mac;
    int prefix_length = 0;

    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0) {
        return;
    }

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || context_.network.interface_name != ifa->ifa_name) {
            continue;
        }

        if (ifa->ifa_addr->sa_family == AF_INET) {
            char ip_buf[INET_ADDRSTRLEN];
            auto* addr = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
            if (inet_ntop(AF_INET, &addr->sin_addr, ip_buf, sizeof(ip_buf))) {
                local_ip = std::string(ip_buf);
            }
            if (ifa->ifa_netmask) {
                auto* mask = reinterpret_cast<sockaddr_in*>(ifa->ifa_netmask);
                uint32_t netmask = ntohl(mask->sin_addr.s_addr);
                prefix_length = __builtin_popcount(netmask);
            }
        } else if (ifa->ifa_addr->sa_family == AF_PACKET) {
            auto* s = reinterpret_cast<sockaddr_ll*>(ifa->ifa_addr);
            if (s->sll_halen == 6) {
                char mac_buf[18];
                snprintf(mac_buf, sizeof(mac_buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                         s->sll_addr[0], s->sll_addr[1], s->sll_addr[2],
                         s->sll_addr[3], s->sll_addr[4], s->sll_addr[5]);
                local_mac = std::string(mac_buf);
            }
        }
    }
    freeifaddrs(ifaddr);

    auto baseline = db_.get_network_baseline(context_.network.interface_name);
    context_.network.local_ip = local_ip;
    context_.network.local_mac = local_mac;
    context_.network.prefix_length = prefix_length;
    context_.network.gateway_ip = readDefaultGateway(context_.network.interface_name);
    context_.network.gateway_mac = context_.network.gateway_ip ? readArpMac(*context_.network.gateway_ip) : std::nullopt;
    context_.network.trusted_dns_servers = baseline && !baseline->trusted_dns_servers.empty()
        ? baseline->trusted_dns_servers
        : readResolvers();
    context_.network.trusted_dhcp_server = baseline ? baseline->trusted_dhcp_server : std::nullopt;
    if (baseline && baseline->gateway_mac && !context_.network.gateway_mac) {
        context_.network.gateway_mac = baseline->gateway_mac;
    }
    context_.network.refreshed_at = std::chrono::steady_clock::now();
}

void SignatureEngine::RefreshWifiObservations()
{
    if (context_.network.interface_name.empty()) {
        return;
    }

    const auto observations = readNmcliWifi(context_.network.interface_name);
    context_.wifi_observations = observations;
    if (observations.empty()) {
        return;
    }

    auto existing_profiles = db_.get_wifi_profiles(context_.network.interface_name);
    for (const auto& observation : observations) {
        bool approved = false;
        for (const auto& profile : existing_profiles) {
            if (profile.interface_name == context_.network.interface_name && profile.ssid == observation.ssid && profile.bssid && *profile.bssid == observation.bssid) {
                approved = profile.is_approved;
                break;
            }
        }

        if (!approved && observation.in_use) {
            bool has_approved_for_ssid = false;
            for (const auto& profile : existing_profiles) {
                if (profile.interface_name == context_.network.interface_name && profile.ssid == observation.ssid && profile.is_approved) {
                    has_approved_for_ssid = true;
                    break;
                }
            }
            approved = !has_approved_for_ssid;
        }

        DatabaseManager::WifiProfile profile;
        profile.interface_name = context_.network.interface_name;
        profile.ssid = observation.ssid;
        profile.bssid = observation.bssid;
        profile.security_mode = observation.security_mode;
        profile.channel_history = std::to_string(observation.channel);
        profile.rssi_history_summary = std::to_string(observation.signal);
        profile.is_approved = approved;
        db_.upsert_wifi_profile(profile);
    }
}

void SignatureEngine::HandleFinding(const Finding& finding, const Signature& sig)
{
    DatabaseManager::DetectorFinding db_finding;
    db_finding.attack_id = finding.attack_id;
    db_finding.confidence = finding.confidence;
    db_finding.message = finding.message;
    db_finding.evidence_json = finding.evidence_json;
    db_finding.src_ip = finding.src_ip;
    db_finding.src_mac = finding.src_mac;
    db_finding.dst_ip = finding.dst_ip;
    db_finding.dst_mac = finding.dst_mac;
    db_finding.interface_name = finding.interface_name;
    db_.createDetectorFinding(db_finding);

    const bool meets_threshold = finding.confidence >= sig.min_confidence;
    if (!meets_threshold) {
        return;
    }

    const auto now = std::chrono::steady_clock::now();
    const std::string key = cooldownKey(finding);
    auto cooldown_it = cooldowns_.find(key);
    const bool in_cooldown = cooldown_it != cooldowns_.end() &&
        (now - cooldown_it->second) < std::chrono::seconds(sig.cooldown_seconds);
    if (in_cooldown) {
        return;
    }

    long long alert_id = -1;
    if (sig.action == "ALERT" || sig.action == "BLOCK" || sig.action == "DROP") {
        alert_id = db_.createAlert(
            finding.alert_type.empty() ? sig.name : finding.alert_type,
            finding.message,
            sig.id,
            finding.src_ip,
            finding.src_mac);

        DatabaseManager::LogContext context;
        context.src_ip = finding.src_ip;
        context.src_mac = finding.src_mac;
        if (alert_id > 0) {
            context.alert_id = alert_id;
        }
        db_.createLog("ALERT_EMITTED", finding.message, context);
        SendAlert(finding.message, db_);
    } else if (sig.action == "LOG") {
        DatabaseManager::LogContext context;
        context.src_ip = finding.src_ip;
        context.src_mac = finding.src_mac;
        db_.createLog("SIGNATURE_LOG", finding.message, context);
    }

    if (sig.action == "BLOCK" || sig.action == "DROP") {
        if (finding.block_ip) {
            db_.addBlock(BLOCK_TYPE_IP, *finding.block_ip);
        }
        if (finding.block_mac) {
            db_.addBlock(BLOCK_TYPE_MAC, *finding.block_mac);
        }
    }

    cooldowns_[key] = now;
}

void SignatureEngine::HandleFindings(const std::vector<Finding>& findings, const Signature& sig)
{
    for (const auto& finding : findings) {
        HandleFinding(finding, sig);
    }
}

void SignatureEngine::Tick()
{
    const auto now = std::chrono::steady_clock::now();
    if (next_signature_refresh_.time_since_epoch().count() == 0 || now >= next_signature_refresh_) {
        LoadSignatures();
        next_signature_refresh_ = now + std::chrono::seconds(10);
    }

    if (next_network_refresh_.time_since_epoch().count() == 0 || now >= next_network_refresh_) {
        RefreshNetworkSnapshot();
        PersistNetworkBaseline();
        next_network_refresh_ = now + std::chrono::seconds(30);
    }

    if (next_wifi_refresh_.time_since_epoch().count() == 0 || now >= next_wifi_refresh_) {
        RefreshWifiObservations();
        if (auto sig = GetSignature(ATTACK_EVIL_TWIN)) {
            HandleFindings(evil_twin_detector_.Evaluate(context_, *sig, db_.get_wifi_profiles(context_.network.interface_name)), *sig);
        }
        next_wifi_refresh_ = now + std::chrono::seconds(15);
    }
}

void SignatureEngine::Proccess(Packet& packet)
{
    Tick();

    if (packet.eth_type == ETH_P_IP) {
        arp_detector_.ObserveIpTraffic(packet, context_);
    }

    if (packet.eth_type == ETH_P_ARP) {
        if (auto sig = GetSignature(ATTACK_ARP_SPOOFING)) {
            HandleFindings(arp_detector_.Process(packet, context_, *sig), *sig);
        }
        return;
    }

    if (auto sig = GetSignature(ATTACK_IP_SPOOFING)) {
        HandleFindings(ip_detector_.Process(packet, context_, *sig), *sig);
    }

    if (packet.protocol == IPPROTO_UDP) {
        if (auto sig = GetSignature(ATTACK_DNS_SPOOFING)) {
            HandleFindings(dns_detector_.Process(packet, context_, *sig), *sig);
        }
        if (auto sig = GetSignature(ATTACK_DHCP_SPOOFING)) {
            HandleFindings(dhcp_detector_.Process(packet, context_, *sig), *sig);
        }
    }

    if (packet.protocol == IPPROTO_TCP) {
        if (auto sig = GetSignature(ATTACK_DOS_SYN_FLOOD)) {
            HandleFindings(dos_detector_.Process(packet, context_, *sig), *sig);
        }
    }
}

void SignatureEngine::HandleTrafficSpike(
    int total_packets,
    const std::optional<std::string>& top_source_ip,
    const std::chrono::system_clock::time_point&)
{
    auto sig = GetSignature(ATTACK_TRAFFIC_SPIKE);
    if (!sig) {
        return;
    }

    const double baseline = traffic_ewma_initialized_ ? traffic_ewma_ : static_cast<double>(total_packets);
    const int computed_threshold = std::max(sig->threshold_count, static_cast<int>(std::max(1.0, baseline * 3.0)));
    const int threshold = sig->useDynamicThreshold ? computed_threshold : sig->threshold_count;

    if (total_packets > threshold) {
        Finding finding;
        finding.attack_id = ATTACK_TRAFFIC_SPIKE;
        finding.alert_type = "TRAFFIC_SPIKE";
        finding.confidence = total_packets > threshold * 2 ? 90 : 78;
        finding.src_ip = top_source_ip;
        if (!context_.network.interface_name.empty()) {
            finding.interface_name = context_.network.interface_name;
        }
        std::ostringstream msg;
        msg << "Traffic spike detected: " << total_packets << " packets in the current minute"
            << ", threshold=" << threshold;
        if (top_source_ip) {
            msg << ", top source=" << *top_source_ip;
        }
        finding.message = msg.str();

        std::ostringstream evidence;
        evidence << '{'
                 << "\"total_packets\":" << total_packets << ','
                 << "\"threshold\":" << threshold << ','
                 << "\"baseline\":" << baseline;
        if (top_source_ip) {
            evidence << ',' << "\"top_source_ip\":" << QuoteJson(*top_source_ip);
        }
        evidence << '}';
        finding.evidence_json = evidence.str();
        HandleFinding(finding, *sig);
    }

    traffic_ewma_ = traffic_ewma_initialized_ ? ((traffic_ewma_ * 0.7) + (total_packets * 0.3)) : total_packets;
    traffic_ewma_initialized_ = true;
}
