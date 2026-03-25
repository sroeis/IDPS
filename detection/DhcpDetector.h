#pragma once
#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../xdp/src/Packet.h"

class DhcpDetector {
public:
    std::vector<Finding> Process(const Packet& packet, DetectionContext& context, const Signature& sig);

private:
    struct DhcpTransaction {
        std::string first_server;
        std::chrono::steady_clock::time_point seen_at{};
    };

    std::unordered_map<uint32_t, DhcpTransaction> transactions_;
    std::unordered_map<std::string, int> rogue_server_counts_;
};
