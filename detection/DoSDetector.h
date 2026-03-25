#pragma once
#include <chrono>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../xdp/src/Packet.h"

class DoSDetector {
public:
    std::vector<Finding> Process(const Packet& packet, DetectionContext& context, const Signature& sig);

private:
    struct WindowState {
        std::deque<std::chrono::steady_clock::time_point> syns;
        std::deque<std::chrono::steady_clock::time_point> completions;
    };

    std::unordered_map<std::string, WindowState> per_source_;
    std::unordered_map<std::string, WindowState> per_service_;
};
