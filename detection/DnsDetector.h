#pragma once
#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../xdp/src/Packet.h"

class DnsDetector {
public:
    std::vector<Finding> Process(const Packet& packet, DetectionContext& context, const Signature& sig);

private:
    struct OutstandingQuery {
        std::string question;
        uint16_t qtype = 0;
        uint16_t local_port = 0;
        std::string resolver_ip;
        std::chrono::steady_clock::time_point seen_at{};
    };

    struct RecentResponse {
        std::string responder_ip;
        std::chrono::steady_clock::time_point seen_at{};
    };

    std::unordered_map<std::string, OutstandingQuery> outstanding_queries_;
    std::unordered_map<std::string, RecentResponse> recent_responses_;
};
