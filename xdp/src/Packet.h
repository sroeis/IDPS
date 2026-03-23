#pragma once

#include <string.h>
#include <string>
#include <cstdint>
#include <cstdio>
#include <arpa/inet.h>
#include <cstring>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <netinet/in.h>
#include "Event.h"

#define ETH_P_IP  0x0800
#define ETH_P_ARP 0x0806

class Packet
{
public:
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    std::string src_mac;
    std::string dst_mac;
    uint8_t protocol = 0;
    uint16_t eth_type;

    // ARP-specific fields
    std::string arp_sender_ip;
    std::string arp_target_ip;
    std::string arp_sender_mac;
    std::string arp_target_mac;
    uint16_t arp_opcode = 0;  // 1 = request, 2 = reply

    Packet() = default;
    Packet(const std::string &s_src, const std::string &s_dst,
        uint16_t s_port, uint16_t d_port, uint8_t proto, uint16_t eth_type_val, 
        const std::string &arp_sender_ip_val, const std::string &arp_target_ip_val,
        const std::string &arp_sender_mac_val, const std::string &arp_target_mac_val, uint16_t arp_opcode_val,
        const std::string &s_mac, const std::string &d_mac)
    : src_ip(s_src), dst_ip(s_dst), src_port(s_port), dst_port(d_port), protocol(proto), eth_type(eth_type_val),
        arp_sender_ip(arp_sender_ip_val), arp_target_ip(arp_target_ip_val),
        arp_sender_mac(arp_sender_mac_val), arp_target_mac(arp_target_mac_val), arp_opcode(arp_opcode_val),
        src_mac(s_mac), dst_mac(d_mac) {}

    static const char* protocol_to_string(uint8_t proto) {
        switch (proto) {
            case IPPROTO_TCP:
                return "TCP";
            case IPPROTO_UDP:
                return "UDP";
            case IPPROTO_ICMP:
                return "ICMP";
            default:
                return nullptr;
        }
    }

    std::string to_string() const {
        char buf[512];
        if(eth_type == ETH_P_ARP)
        {
            snprintf(buf, sizeof(buf), "ARP opcode=%u sender_ip=%s sender_mac=%s target_ip=%s target_mac=%s",
                     arp_opcode, arp_sender_ip.c_str(), arp_sender_mac.c_str(), 
                     arp_target_ip.c_str(), arp_target_mac.c_str());
        }else{
            const char* protocol_name = protocol_to_string(protocol);
            if (protocol_name) {
                snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%s eth_type=%u src_mac=%s dst_mac=%s",
                        src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, protocol_name, eth_type, src_mac.c_str(), dst_mac.c_str());
            } else {
                snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%u eth_type=%u src_mac=%s dst_mac=%s",
                        src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, (unsigned)protocol, eth_type, src_mac.c_str(), dst_mac.c_str());
            }
        }
        return std::string(buf);
    }
    static std::string mac_to_string(const uint8_t mac[6]) {
        std::ostringstream oss;
        for (int i = 0; i < 6; i++) {
            if (i > 0) oss << ":";
            oss << std::hex << std::setw(2) << std::setfill('0') << (unsigned)mac[i];
        }
        return oss.str();
    }

    static Packet from_event(const struct event_t &e)
    {
        Packet pkt;
        pkt.eth_type = ntohs(e.eth_type);
        
        if (pkt.eth_type == ETH_P_ARP) 
        {
            // Handle ARP packet
            char sender_buf[INET_ADDRSTRLEN], target_buf[INET_ADDRSTRLEN];
            struct in_addr sender_addr, target_addr;
            sender_addr.s_addr = e.arp_sender_ip;
            target_addr.s_addr = e.arp_target_ip;
            
            if (inet_ntop(AF_INET, &sender_addr, sender_buf, sizeof(sender_buf))) {
                pkt.arp_sender_ip = std::string(sender_buf);
            }
            if (inet_ntop(AF_INET, &target_addr, target_buf, sizeof(target_buf))) {
                pkt.arp_target_ip = std::string(target_buf);
            }
            
            pkt.arp_sender_mac = mac_to_string(e.arp_sender_mac);
            pkt.arp_target_mac = mac_to_string(e.arp_target_mac);
            pkt.arp_opcode = ntohs(e.arp_opcode);
            
            // For ARP, also set src_ip/dst_ip for convenience
            pkt.src_ip = pkt.arp_sender_ip;
            pkt.dst_ip = pkt.arp_target_ip;
        } 
        else{
            // Convert IPs to presentation form
            char src_buf[INET_ADDRSTRLEN], dst_buf[INET_ADDRSTRLEN];
            struct in_addr src_addr, dst_addr;
            src_addr.s_addr = e.src_ip;
            dst_addr.s_addr = e.dst_ip;

            if (!inet_ntop(AF_INET, &src_addr, src_buf, sizeof(src_buf))) 
            {
                strncpy(src_buf, "0.0.0.0", sizeof(src_buf));
                src_buf[sizeof(src_buf)-1] = '\0';
            }
            if (!inet_ntop(AF_INET, &dst_addr, dst_buf, sizeof(dst_buf)))
            {
                strncpy(dst_buf, "0.0.0.0", sizeof(dst_buf));
                dst_buf[sizeof(dst_buf)-1] = '\0';
            }

            // Ports stored in event_t are network order (copied from TCP/UDP headers), convert to host order
            uint16_t src_port = ntohs(e.src_port);
            uint16_t dst_port = ntohs(e.dst_port);

            pkt.src_ip = std::string(src_buf);
            pkt.dst_ip = std::string(dst_buf);
            pkt.src_port = src_port;
            pkt.dst_port = dst_port;
            pkt.src_mac = mac_to_string(e.src_mac);
            pkt.dst_mac = mac_to_string(e.dst_mac);
            pkt.protocol = e.protocol;
        }        
        return pkt;

    }
};