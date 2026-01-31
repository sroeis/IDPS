#pragma once

#include <string>
#include <cstdint>
#include <cstdio>
#include <arpa/inet.h>
#include <cstring>
#include "Event.h"


class Packet
{
public:
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;
    uint16_t eth_type;

    Packet() = default;
    Packet(const std::string &s_src, const std::string &s_dst,
           uint16_t s_port, uint16_t d_port, uint8_t proto, uint16_t eth_type_val)
        : src_ip(s_src), dst_ip(s_dst), src_port(s_port), dst_port(d_port), protocol(proto), eth_type(eth_type_val) {}

    std::string to_string() const {
        char buf[256];
        snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%u eth_type=%u",
                 src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, (unsigned)protocol, eth_type);
        return std::string(buf);
    }

    static Packet from_event(const struct event_t &e)
    {
        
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

        Packet pkt(std::string(src_buf), std::string(dst_buf), src_port, dst_port, e.protocol, e.eth_type);
        
        return pkt;

    }
};