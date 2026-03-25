#pragma once
#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>
#include "DetectionTypes.h"
#include "Signature.h"
#include "../database/DatabaseManager.h"

class EvilTwinDetector {
public:
    std::vector<Finding> Evaluate(const DetectionContext& context, const Signature& sig, const std::vector<DatabaseManager::WifiProfile>& profiles);

private:
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> ssid_churn_;
};
