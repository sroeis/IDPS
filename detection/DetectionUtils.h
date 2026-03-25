#pragma once
#include <optional>
#include <string>
#include <vector>
#include "DetectionTypes.h"
#include "../xdp/src/Packet.h"

std::string JsonEscape(const std::string& value);
std::string QuoteJson(const std::string& value);
bool ContainsString(const std::vector<std::string>& values, const std::string& candidate);
std::optional<std::string> GetTrustedMacForIp(const DetectionContext& context, const std::string& ip);
bool IsValidIpv4Address(const std::string& ip);
bool IsReservedSourceIp(const std::string& ip);
