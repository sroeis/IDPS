#pragma once
#include <chrono>
#include <unordered_map>
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../xdp/src/Packet.h"

class ArpDetector {
public:
    std::vector<Finding> Process(const Packet& packet, DetectionContext& context, const Signature& sig);
    void ObserveIpTraffic(const Packet& packet, DetectionContext& context);

private:
    std::unordered_map<std::string, int> repeated_conflicts_;
    void promoteBinding(ArpBinding& binding, bool trusted, bool gateway_binding);
};
