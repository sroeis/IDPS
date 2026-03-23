#include "SignatureEngine.h"
#include <algorithm>
#include <arpa/inet.h>
#include <iostream>
#include <sstream>

SignatureEngine::SignatureEngine(DatabaseManager& db) : db_(db), arp_detector_(db) {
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
        sig.action = db_sig.action;
        sig.threshold_count = db_sig.threshold_count;
        sig.threshold_window_seconds = db_sig.threshold_window_seconds;
        signatures_[sig.id] = sig;
    }

    // If no signatures in DB, create defaults (fallback)
    if (signatures_.empty()) {
        std::cout << "[SIGNATURE ENGINE] No signatures in database, using defaults..." << std::endl;
        Signature sig;
        sig.id = ATTACK_DOS_SYN_FLOOD;
        sig.name = "SYN Flood DoS";
        sig.protocol = "TCP";
        sig.isEnabled = true;
        sig.action = "BLOCK";
        sig.threshold_count = 100;
        sig.threshold_window_seconds = 10;
        signatures_[sig.id] = sig;

        sig.id = ATTACK_DNS_HIJACKING;
        sig.name = "DNS Hijacking";
        sig.protocol = "UDP";
        sig.isEnabled = true;
        sig.action = "ALERT";
        sig.threshold_count = 3;
        sig.threshold_window_seconds = 60;
        signatures_[sig.id] = sig;

        sig.id = ATTACK_IP_SPOOFING;
        sig.name = "IP Spoofing";
        sig.protocol = "";
        sig.isEnabled = true;
        sig.action = "ALERT";
        sig.threshold_count = 5;
        sig.threshold_window_seconds = 60;
        signatures_[sig.id] = sig;
    }
    
    std::cout << "[SIGNATURE ENGINE] Loaded " << signatures_.size() << " signatures" << std::endl;
}

void SignatureEngine::Proccess(Packet& packet)
{
    std::lock_guard<std::mutex> lock(signatures_mutex_);

    // Process each enabled signature
    for (auto& [id, sig] : signatures_) {
        if (!sig.isEnabled) continue;
        
        // Check if protocol matches
        if (!MatchProtocol(sig, packet)) continue;

        switch (id) {
            case ATTACK_DOS_SYN_FLOOD:
                //DetectSynFlood(packet, sig);
                break;
            case ATTACK_DNS_HIJACKING:
                //DetectDnsHijacking(packet, sig);
                break;
            case ATTACK_IP_SPOOFING:
                //DetectIpSpoofing(packet, sig);
                break;
            case ATTACK_ARP_SPOOFING:
                arp_detector_.ProcessArpPacket(packet);
                break;
            default:
                break;
        }
    }
}

bool SignatureEngine::DoesSignatureExist(int id)
{
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    auto it = signatures_.find(id);
    return it != signatures_.end() && it->second.isEnabled;
}

bool SignatureEngine::MatchProtocol(const Signature& sig, const Packet& packet) {
    if (sig.protocol.empty()) return true;
    if (packet.eth_type == ETH_P_ARP) return sig.protocol == "ARP";
    if (packet.protocol == IPPROTO_TCP) return sig.protocol == "TCP";
    if (packet.protocol == IPPROTO_UDP) return sig.protocol == "UDP";
    if (packet.protocol == IPPROTO_ICMP) return sig.protocol == "ICMP";
    return false;
}

void SignatureEngine::TakeAction(
    const Signature& sig,
    const std::optional<std::string>& attacker_ip,
    const std::optional<std::string>& attacker_mac,
    const std::string& message)
{
    std::cout << "[SIGNATURE ENGINE] " << sig.name << ": " << message << std::endl;

    const bool shouldAlert = sig.action == "ALERT" || sig.action == "BLOCK" || sig.action == "DROP";
    long long alert_id = -1;
    if (shouldAlert) {
        alert_id = db_.createAlert(sig.name, message, sig.id, attacker_ip, attacker_mac);
        DatabaseManager::LogContext context;
        context.src_ip = attacker_ip;
        context.src_mac = attacker_mac;
        if (alert_id > 0) context.alert_id = alert_id;
        db_.createLog("ALERT_EMITTED", message, context);
        SendAlert("[ALERT] " + sig.name + ": " + message, db_);
    }

    if ((sig.action == "BLOCK" || sig.action == "DROP") && attacker_ip) {
        std::cout << "[SIGNATURE ENGINE] Blocking IP: " << attacker_ip.value() << std::endl;
        db_.addBlock(BLOCK_TYPE_IP, *attacker_ip);
    }

    if (sig.action == "LOG") {
        DatabaseManager::LogContext context;
        context.src_ip = attacker_ip;
        context.src_mac = attacker_mac;
        db_.createLog("SIGNATURE_LOG", sig.name + ": " + message, context);
    }
}

bool SignatureEngine::CheckThreshold(const std::string& key, int threshold_count, int window_seconds) {
    std::lock_guard<std::mutex> lock(trackers_mutex_);
    auto& tracker = event_trackers_[key];
    std::lock_guard<std::mutex> tracker_lock(tracker.mutex);

    auto now = std::chrono::steady_clock::now();
    auto window_start = now - std::chrono::seconds(window_seconds);
    
    // Remove old timestamps outside the window
    tracker.timestamps.erase(
        std::remove_if(tracker.timestamps.begin(), tracker.timestamps.end(),
            [window_start](const auto& ts) { return ts < window_start; }),
        tracker.timestamps.end()
    );
    // Check if threshold is exceeded
    return tracker.timestamps.size() >= static_cast<size_t>(threshold_count);
}

void SignatureEngine::RecordEvent(const std::string& key) {
    std::lock_guard<std::mutex> lock(trackers_mutex_);
    auto& tracker = event_trackers_[key];
    std::lock_guard<std::mutex> tracker_lock(tracker.mutex);
    tracker.timestamps.push_back(std::chrono::steady_clock::now());
    
    // Limit size to prevent memory issues
    if (tracker.timestamps.size() > 10000) {
        tracker.timestamps.erase(tracker.timestamps.begin());
    }
}

void SignatureEngine::DetectSynFlood(const Packet& packet, const Signature& sig) { (void)packet; (void)sig; }
void SignatureEngine::DetectDnsHijacking(const Packet& packet, const Signature& sig) { (void)packet; (void)sig; }
void SignatureEngine::DetectIpSpoofing(const Packet& packet, const Signature& sig) { (void)packet; (void)sig; }
