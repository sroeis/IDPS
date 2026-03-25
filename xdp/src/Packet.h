#pragma once

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include "Event.h"

#define ETH_P_IP  0x0800
#define ETH_P_ARP 0x0806

class Packet
{
public:
    uint64_t timestamp_ns = 0;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    std::string src_mac;
    std::string dst_mac;
    uint8_t protocol = 0;
    uint16_t eth_type = 0;
    uint8_t tcp_flags = 0;
    uint8_t ttl = 0;
    uint16_t ip_total_length = 0;
    uint16_t udp_length = 0;
    uint16_t payload_len = 0;
    std::array<uint8_t, EVENT_PAYLOAD_BYTES> payload{};

    std::string arp_sender_ip;
    std::string arp_target_ip;
    std::string arp_sender_mac;
    std::string arp_target_mac;
    uint16_t arp_opcode = 0;

    Packet() = default;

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

    bool has_tcp_flag(uint8_t mask) const {
        return (tcp_flags & mask) == mask;
    }

    std::string payload_hex() const {
        std::ostringstream oss;
        for (size_t i = 0; i < payload_len && i < payload.size(); ++i) {
            if (i != 0) oss << ' ';
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(payload[i]);
        }
        return oss.str();
    }

    std::string to_string() const {
        char buf[768];
        if (eth_type == ETH_P_ARP) {
            snprintf(buf, sizeof(buf), "ARP opcode=%u sender_ip=%s sender_mac=%s target_ip=%s target_mac=%s",
                     arp_opcode, arp_sender_ip.c_str(), arp_sender_mac.c_str(),
                     arp_target_ip.c_str(), arp_target_mac.c_str());
        } else {
            const char* protocol_name = protocol_to_string(protocol);
            if (protocol_name) {
                snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%s eth_type=%u src_mac=%s dst_mac=%s flags=0x%02x ttl=%u payload=%u",
                         src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, protocol_name, eth_type,
                         src_mac.c_str(), dst_mac.c_str(), static_cast<unsigned>(tcp_flags),
                         static_cast<unsigned>(ttl), static_cast<unsigned>(payload_len));
            } else {
                snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%u eth_type=%u src_mac=%s dst_mac=%s flags=0x%02x ttl=%u payload=%u",
                         src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, static_cast<unsigned>(protocol), eth_type,
                         src_mac.c_str(), dst_mac.c_str(), static_cast<unsigned>(tcp_flags),
                         static_cast<unsigned>(ttl), static_cast<unsigned>(payload_len));
            }
        }
        return std::string(buf);
    }

    static std::string mac_to_string(const uint8_t mac[6]) {
        std::ostringstream oss;
        for (int i = 0; i < 6; i++) {
            if (i > 0) oss << ":";
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(mac[i]);
        }
        return oss.str();
    }

    static Packet from_event(const struct event_t &e)
    {
        Packet pkt;
        pkt.timestamp_ns = e.ts_ns;
        pkt.eth_type = ntohs(e.eth_type);
        pkt.tcp_flags = e.tcp_flags;
        pkt.ttl = e.ttl;
        pkt.ip_total_length = e.ip_total_length;
        pkt.udp_length = e.udp_length;
        pkt.payload_len = std::min<uint16_t>(e.payload_len, EVENT_PAYLOAD_BYTES);
        std::copy(std::begin(e.payload), std::end(e.payload), pkt.payload.begin());

        pkt.src_mac = mac_to_string(e.src_mac);
        pkt.dst_mac = mac_to_string(e.dst_mac);

        if (pkt.eth_type == ETH_P_ARP)
        {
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
            pkt.src_ip = pkt.arp_sender_ip;
            pkt.dst_ip = pkt.arp_target_ip;
        }
        else {
            char src_buf[INET_ADDRSTRLEN], dst_buf[INET_ADDRSTRLEN];
            struct in_addr src_addr, dst_addr;
            src_addr.s_addr = e.src_ip;
            dst_addr.s_addr = e.dst_ip;

            if (!inet_ntop(AF_INET, &src_addr, src_buf, sizeof(src_buf))) {
                strncpy(src_buf, "0.0.0.0", sizeof(src_buf));
                src_buf[sizeof(src_buf) - 1] = '\0';
            }
            if (!inet_ntop(AF_INET, &dst_addr, dst_buf, sizeof(dst_buf))) {
                strncpy(dst_buf, "0.0.0.0", sizeof(dst_buf));
                dst_buf[sizeof(dst_buf) - 1] = '\0';
            }

            pkt.src_ip = std::string(src_buf);
            pkt.dst_ip = std::string(dst_buf);
            pkt.src_port = ntohs(e.src_port);
            pkt.dst_port = ntohs(e.dst_port);
            pkt.protocol = e.protocol;
        }
        return pkt;
    }
};
