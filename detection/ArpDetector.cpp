#include "ArpDetector.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <chrono>

ArpDetector::ArpDetector(DatabaseManager& db) : db_(db) {
}

void ArpDetector::ProcessArpPacket(const Packet& packet) {
    if (packet.eth_type != ETH_P_ARP) {
        return;
    }
    
    // Only process ARP replies (opcode 2) for spoofing detection
    // ARP requests (opcode 1) are normal and we can learn from them too
    if (packet.arp_opcode == 2) {  // ARP Reply
        if (DetectArpSpoofing(packet)) {
            std::cout << "[ARP DETECTOR] Potential ARP spoofing detected!" << std::endl;
        }
    } else if (packet.arp_opcode == 1) {  // ARP Request
        // Learn from ARP requests as well (sender info is in the request)
        UpdateArpTable(packet.arp_sender_ip, packet.arp_sender_mac);
    }
}

bool ArpDetector::DetectArpSpoofing(const Packet& packet) {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);
    
    const std::string& sender_ip = packet.arp_sender_ip;
    const std::string& sender_mac = packet.arp_sender_mac;
    
    // Check if we have a mapping for this IP
    auto it = arp_table_.find(sender_ip);
    
    if (it != arp_table_.end()) {
        // We have a previous mapping
        if (it->second != sender_mac) {
            // CONFLICT: Same IP, different MAC address!
            std::cout << "[ARP DETECTOR] Conflict detected: IP " << sender_ip 
                      << " was mapped to " << it->second 
                      << " but now claims to be " << sender_mac << std::endl;
            
            HandleArpSpoofing(packet, it->second);
            return true;
        }
    } else {
        // First time seeing this IP-MAC pair, add it to our table
        UpdateArpTable(sender_ip, sender_mac);
    }
    
    return false;
}

void ArpDetector::HandleArpSpoofing(const Packet& packet, const std::string& conflicting_mac) {
    const std::string& sender_ip = packet.arp_sender_ip;
    const std::string& sender_mac = packet.arp_sender_mac;
    
    auto now = std::chrono::steady_clock::now();
    
    // Get or create suspicious activity record
    auto& activity = suspicious_ips_[sender_ip];
    
    // Check if conflicts are within time window
    if (activity.first_seen.time_since_epoch().count() == 0) {
        activity.first_seen = now;
    }
    activity.last_seen = now;
    
    // Check if we're still within the time window
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - activity.first_seen).count();
    
    if (elapsed > CONFLICT_WINDOW_SECONDS) {
        // Reset if outside window
        activity.conflict_count = 1;
        activity.first_seen = now;
    } else {
        activity.conflict_count++;
    }
    
    std::cout << "[ARP DETECTOR] Conflict count for " << sender_ip 
              << ": " << activity.conflict_count << std::endl;
    
    // Send alert if threshold reached
    if (activity.conflict_count >= MAX_CONFLICTS_BEFORE_ALERT) {
        std::ostringstream alert_msg;
        alert_msg << "ARP Spoofing Alert: IP " << sender_ip 
                  << " is claiming MAC " << sender_mac 
                  << " but was previously mapped to " << conflicting_mac 
                  << ". Conflict count: " << activity.conflict_count;
        
        std::cout << "[ARP DETECTOR] " << alert_msg.str() << std::endl;
        
        // Send email alert (we want to get email from config/DB)
        //SendAlert("roeis239@gmail.com", "System started successfully.");
        SendAlert("admin@idps.local", alert_msg.str());
        
        // Block if severe enough
        if (activity.conflict_count >= MAX_CONFLICTS_BEFORE_BLOCK) {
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
            //SendAlert("roeis239@gmail.com", "System started successfully.");
            SendAlert("admin@idps.local", block_msg.str());
        }
    }
    
    // Update table with new MAC (but we've already flagged it as suspicious)
    // This allows us to detect if it switches back
    arp_table_[sender_ip] = sender_mac;
}

void ArpDetector::UpdateArpTable(const std::string& ip, const std::string& mac) {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);
    arp_table_[ip] = mac;
}

bool ArpDetector::IsValidArpReply(const Packet& packet) {
    // Basic validation: check if it's an ARP reply
    return packet.arp_opcode == 2 && !packet.arp_sender_ip.empty() && !packet.arp_sender_mac.empty();
}

std::map<std::string, std::string> ArpDetector::GetArpTable() const {
    std::lock_guard<std::mutex> lock(arp_table_mutex_);
    return std::map<std::string, std::string>(arp_table_.begin(), arp_table_.end());
}
