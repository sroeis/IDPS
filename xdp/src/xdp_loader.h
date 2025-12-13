#pragma once
#include <string>
#include <optional>
#include <bpf/libbpf.h>
#include "database/DatabaseManager.h"

// ---- Global map FDs ----
extern int blockedip_map_fd;
extern int blockedMAC_map_fd;
extern int blockedport_map_fd;

// ---- Structs ----
struct event_t {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
};

struct mac_key_t {
    __u8 addr[6];
};

// Called by ring buffer
static int handle_event(void *ctx, void *data, size_t len);

// Blocking logic
void Block(struct bpf_object* obj, DatabaseManager &db);

// Unblock IP/MAC/port
void UnBlock(struct bpf_object* obj,
             std::optional<std::string> ip,
             std::optional<std::string> mac,
             std::optional<uint16_t> port);

// Interface selection
std::string GetInterfaces();

// Load XDP program and start sniffer loop
int Load(DatabaseManager &db);
