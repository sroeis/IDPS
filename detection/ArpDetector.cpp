#include "ArpDetector.h"
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>

ArpDetector::ArpDetector(DatabaseManager& db) : db_(db) {
}

void ArpDetector::ProcessArpPacket(const Packet& packet, const Signature& sig) {
    if (packet.eth_type != ETH_P_ARP) {
        return;
    }

    // Only process ARP replies (opcode 2) for spoofing detection
    // ARP requests (opcode 1) are normal and we can learn from them too
    if (packet.arp_opcode == 2) {  // ARP Reply
        if (!IsValidArpReply(packet)) {
            return;
        }

        if (DetectArpSpoofing(packet, sig)) {
            std::cout << "[ARP DETECTOR] Potential ARP spoofing detected!" << std::endl;
        }
    } else if (packet.arp_opcode == 1) {  // ARP Request
        // Learn from ARP requests as well (sender info is in the request)
        UpdateArpTable(packet.arp_sender_ip, packet.arp_sender_mac);
    }
}

bool ArpDetector::DetectArpSpoofing(const Packet& packet, const Signature& sig) {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);

    const std::string& sender_ip = packet.arp_sender_ip;
    const std::string& sender_mac = packet.arp_sender_mac;

    if (sender_ip.empty() || sender_mac.empty()) {
        return false;
    }

    // Same MAC moving to a new IP can happen legitimately (for example DHCP),
    // so update our learned tables without flagging spoofing for that alone.
    auto mac_it = mac_to_ip_.find(sender_mac);
    if (mac_it != mac_to_ip_.end() && mac_it->second != sender_ip) {
        arp_table_.erase(mac_it->second);
        mac_it->second = sender_ip;
        UpdateArpTableLocked(sender_ip, sender_mac);
        return false;
    }

    // Check if we have a mapping for this IP
    auto it = arp_table_.find(sender_ip);
    if (it != arp_table_.end()) {
        // We have a previous mapping
        if (it->second != sender_mac) {
            // CONFLICT: Same IP, different MAC address!
            std::cout << "[ARP DETECTOR] Conflict detected: IP " << sender_ip
                      << " was mapped to " << it->second
                      << " but now claims to be " << sender_mac << std::endl;
            HandleArpSpoofing(packet, it->second, sig);
            return true;
        }
    } else {
        // First time seeing this IP-MAC pair, add it to our table
        UpdateArpTableLocked(sender_ip, sender_mac);
    }

    return false;
}

void ArpDetector::HandleArpSpoofing(const Packet& packet, const std::string& conflicting_mac, const Signature& sig) {
    // Active verification of the old IP is intentionally deferred here because
    // another host, a sleeping device, or the attacker itself could answer and
    // make that probe unreliable as the deciding signal.
    const std::string& sender_ip = packet.arp_sender_ip;
    const std::string& sender_mac = packet.arp_sender_mac;

    auto now = std::chrono::steady_clock::now();
    const int conflict_window_seconds = std::max(1, sig.threshold_window_seconds);
    const int conflict_threshold = std::max(1, sig.threshold_count);
    
    // Get or create suspicious activity record
    auto& activity = suspicious_ips_[sender_ip];

    // Check if conflicts are within time window
    if (activity.first_seen.time_since_epoch().count() == 0) {
        activity.first_seen = now;
        activity.conflict_count = 0;
    }
    activity.last_seen = now;

    // Check if we're still within the time window
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - activity.first_seen).count();
    
    if (elapsed > conflict_window_seconds) {
        // Reset if outside window
        activity.conflict_count = 1;
        activity.first_seen = now;
    } else {
        activity.conflict_count++;
    }

    std::cout << "[ARP DETECTOR] Conflict count for " << sender_ip 
              << ": " << activity.conflict_count << std::endl;
    
    // Send alert if threshold reached
    if (activity.conflict_count >= conflict_threshold) {
        std::ostringstream alert_msg;
        alert_msg << "ARP Spoofing Alert: IP " << sender_ip
                  << " is claiming MAC " << sender_mac
                  << " but was previously mapped to " << conflicting_mac
                  << ". Conflict count: " << activity.conflict_count;

        std::cout << "[ARP DETECTOR] " << alert_msg.str() << std::endl;

        if (sig.action == "LOG") {
            DatabaseManager::LogContext log_context;
            log_context.src_ip = sender_ip;
            log_context.src_mac = sender_mac;
            db_.createLog("SIGNATURE_LOG", alert_msg.str(), log_context);
            return;
        }

        const auto alert_id = db_.createAlert(
            "ARP_SPOOFING",
            alert_msg.str(),
            sig.id,
            sender_ip,
            sender_mac);

        DatabaseManager::LogContext alert_context;
        alert_context.src_ip = sender_ip;
        alert_context.src_mac = sender_mac;
        if (alert_id > 0) {
            alert_context.alert_id = alert_id;
        }
        db_.createLog("ALERT_EMITTED", alert_msg.str(), alert_context);

        if (sig.action == "ALERT" || sig.action == "BLOCK" || sig.action == "DROP") {
            SendAlert(alert_msg.str(), db_);
        }

        // Block if the signature action requires it
        if (sig.action == "BLOCK" || sig.action == "DROP") {
            std::cout << "[ARP DETECTOR] Blocking IP " << sender_ip 
                      << " due to repeated ARP spoofing attempts" << std::endl;
            
            // Block the IP
            db_.addBlock(BLOCK_TYPE_IP, sender_ip);  // 0 = IP block
            
            // Also block the MAC address
            db_.addBlock(BLOCK_TYPE_MAC, sender_mac);  // 1 = MAC block  

            std::ostringstream block_msg;
            block_msg << "ARP Spoofing Block: IP " << sender_ip
                      << " and MAC " << sender_mac
                      << " have been blocked due to repeated ARP spoofing attempts.";

            const auto block_alert_id = db_.createAlert(
                "ARP_SPOOFING_BLOCK",
                block_msg.str(),
                sig.id,
                sender_ip,
                sender_mac);

            DatabaseManager::LogContext block_context;
            block_context.src_ip = sender_ip;
            block_context.src_mac = sender_mac;
            if (block_alert_id > 0) {
                block_context.alert_id = block_alert_id;
            }
            db_.createLog("ALERT_EMITTED", block_msg.str(), block_context);
            SendAlert(block_msg.str(), db_);
        }
    }
}

void ArpDetector::UpdateArpTable(const std::string& ip, const std::string& mac) {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);
    UpdateArpTableLocked(ip, mac);
}

void ArpDetector::UpdateArpTableLocked(const std::string& ip, const std::string& mac) {
    arp_table_[ip] = mac;
    mac_to_ip_[mac] = ip;
}

bool ArpDetector::IsValidArpReply(const Packet& packet) {
    // Basic validation: check if it's an ARP reply
    return packet.arp_opcode == 2 && !packet.arp_sender_ip.empty() && !packet.arp_sender_mac.empty();
}

std::map<std::string, std::string> ArpDetector::GetArpTable() const {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);
    return std::map<std::string, std::string>(arp_table_.begin(), arp_table_.end());
}
