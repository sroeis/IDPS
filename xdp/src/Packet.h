#pragma once

#include <string>
#include <cstdint>
#include <cstdio>

class Packet
{
public:
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;

    Packet() = default;
    Packet(const std::string &s_src, const std::string &s_dst,
           uint16_t s_port, uint16_t d_port, uint8_t proto)
        : src_ip(s_src), dst_ip(s_dst), src_port(s_port), dst_port(d_port), protocol(proto) {}

    std::string to_string() const {
        char buf[256];
        snprintf(buf, sizeof(buf), "%s:%u -> %s:%u proto=%u",
                 src_ip.c_str(), src_port, dst_ip.c_str(), dst_port, (unsigned)protocol);
        return std::string(buf);
    }
};