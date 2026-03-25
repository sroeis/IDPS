#pragma once
#include <stdint.h>

#define EVENT_PAYLOAD_BYTES 256

#ifdef __cplusplus
extern "C" {
#endif

struct event_t {
    uint64_t ts_ns;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t protocol;
    uint16_t eth_type;
    uint8_t tcp_flags;
    uint8_t ttl;
    uint16_t ip_total_length;
    uint16_t udp_length;
    uint16_t payload_len;
    uint8_t payload[EVENT_PAYLOAD_BYTES];

    uint32_t arp_sender_ip;
    uint32_t arp_target_ip;
    uint8_t arp_sender_mac[6];
    uint8_t arp_target_mac[6];
    uint16_t arp_opcode;
};

struct dropped_event_t {
    uint64_t ts_ns;
    uint32_t src_ip;
    uint8_t src_mac[6];
};

#ifdef __cplusplus
}
#endif
