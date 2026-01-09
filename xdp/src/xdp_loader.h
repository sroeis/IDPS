#pragma once
#ifdef __cplusplus
#include <string>
#include <optional>
#include <bpf/libbpf.h>
#include <mutex>
#include "DatabaseManager.h"
#include "../detection/SignatureEngine.h" 
#include "Packet.h"
#include "Event.h"

extern int blockedip_map_fd;
extern int blockedMAC_map_fd;
extern int blockedport_map_fd;

extern SignatureEngine Engine;

// thread-safe ring of parsed packets for later processing
extern std::vector<Packet> events;
extern std::mutex events_mtx;
static constexpr size_t MAX_EVENTS = 10000;

class DatabaseManager;

// ---- Structs ----

struct mac_key_t {
    __u8 addr[6];
};

// Called by ring buffer
static int handle_event(void *ctx, void *data, size_t len);

// Blocking logic
void Block(DatabaseManager &db);

// Unblock IP/MAC/port
void UnBlock(DatabaseManager &db,
             std::optional<std::string> ip,
             std::optional<std::string> mac,
             std::optional<uint16_t> port);

// Interface selection
std::string GetInterfaces();

// Load XDP program and start sniffer loop
int Load(DatabaseManager &db);

#endif