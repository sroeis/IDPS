#pragma once
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../xdp/src/Packet.h"

class IpDetector {
public:
    std::vector<Finding> Process(const Packet& packet, DetectionContext& context, const Signature& sig);
};
