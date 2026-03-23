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
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t  protocol;
    uint16_t eth_type; // optional: ETH_P_IP, ETH_P_ARP (network byte order recommended)

    //ARP specific fields (only valid if eth_type == ETH_P_ARP)
    uint32_t arp_sender_ip;
    uint32_t arp_target_ip;
    uint8_t arp_sender_mac[6];
    uint8_t arp_target_mac[6];
    uint16_t arp_opcode; // ARP request = 1 , ARP reply = 2 
};

// Minimal dropped packet info (ring-buffer payload)
struct dropped_event_t {
    uint64_t ts_ns;// kernel time (ns); used only for ordering/debug
    uint32_t src_ip;// IPv4 source in network byte order
    uint8_t src_mac[6];
};

#ifdef __cplusplus
}
#endif
