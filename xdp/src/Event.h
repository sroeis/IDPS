#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Keep this POD-only, use stdint types (no C++ members).
struct event_t {
    uint32_t src_ip;   // stored in network byte order (like iph->saddr)
    uint32_t dst_ip;   // network byte order
    uint16_t src_port; // network byte order (like tcp->source)
    uint16_t dst_port; // network byte order
    uint8_t  protocol;
    uint16_t eth_type; // optional: ETH_P_IP, ETH_P_ARP (network byte order recommended)
};

#ifdef __cplusplus
}
#endif