#include "EvilTwinDetector.h"
#include <sstream>
#include "DetectionUtils.h"

namespace {
Finding buildEvilTwinFinding(const DetectionContext& context, const WifiObservation& current, const WifiObservation& observed, int confidence, const std::string& reason)
{
    Finding finding;
    finding.attack_id = 2;
    finding.alert_type = "EVIL_TWIN";
    finding.confidence = confidence;
    if (!context.network.interface_name.empty()) {
        finding.interface_name = context.network.interface_name;
    }
    finding.message = "Potential evil twin for SSID " + current.ssid + ": " + reason;

    std::ostringstream evidence;
    evidence << '{'
             << "\"ssid\":" << QuoteJson(current.ssid) << ','
             << "\"current_bssid\":" << QuoteJson(current.bssid) << ','
             << "\"observed_bssid\":" << QuoteJson(observed.bssid) << ','
             << "\"reason\":" << QuoteJson(reason) << ','
             << "\"current_signal\":" << current.signal << ','
             << "\"observed_signal\":" << observed.signal
             << '}';
    finding.evidence_json = evidence.str();
    return finding;
}
}

std::vector<Finding> EvilTwinDetector::Evaluate(const DetectionContext& context, const Signature&, const std::vector<DatabaseManager::WifiProfile>& profiles)
{
    std::vector<Finding> findings;
    const WifiObservation* current = nullptr;
    for (const auto& observation : context.wifi_observations) {
        if (observation.in_use) {
            current = &observation;
            break;
        }
    }

    if (!current) {
        return findings;
    }

    std::vector<std::string> approved_bssids;
    for (const auto& profile : profiles) {
        if (profile.is_approved && profile.interface_name == context.network.interface_name && profile.ssid == current->ssid && profile.bssid) {
            approved_bssids.push_back(*profile.bssid);
        }
    }

    if (approved_bssids.empty()) {
        return findings;
    }

    for (const auto& observation : context.wifi_observations) {
        if (observation.ssid != current->ssid || observation.bssid == current->bssid) {
            continue;
        }
        if (ContainsString(approved_bssids, observation.bssid)) {
            continue;
        }
        if (observation.security_mode != current->security_mode) {
            continue;
        }

        int confidence = observation.signal > current->signal ? 88 : 76;
        std::string reason = observation.signal > current->signal
            ? "stronger unapproved BSSID advertising the same SSID"
            : "unapproved BSSID advertising the same SSID and security";
        findings.push_back(buildEvilTwinFinding(context, *current, observation, confidence, reason));
    }

    return findings;
}
