#include "DetectionUtils.h"
#include <arpa/inet.h>
#include <sstream>

std::string JsonEscape(const std::string& value)
{
    std::ostringstream out;
    for (const char ch : value) {
        switch (ch) {
            case '\\': out << "\\\\"; break;
            case '"': out << "\\\""; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default: out << ch; break;
        }
    }
    return out.str();
}

std::string QuoteJson(const std::string& value)
{
    return std::string("\"") + JsonEscape(value) + "\"";
}

bool ContainsString(const std::vector<std::string>& values, const std::string& candidate)
{
    for (const auto& value : values) {
        if (value == candidate) {
            return true;
        }
    }
    return false;
}

std::optional<std::string> GetTrustedMacForIp(const DetectionContext& context, const std::string& ip)
{
    auto it = context.arp_bindings.find(ip);
    if (it == context.arp_bindings.end() || !it->second.trusted) {
        return std::nullopt;
    }
    return it->second.mac;
}

bool IsValidIpv4Address(const std::string& ip)
{
    in_addr addr{};
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

bool IsReservedSourceIp(const std::string& ip)
{
    in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
        return true;
    }

    const uint32_t host = ntohl(addr.s_addr);
    if (host == 0 || host == 0xffffffffU) {
        return true;
    }
    if ((host & 0xff000000U) == 0x7f000000U) {
        return true;
    }
    if ((host & 0xf0000000U) == 0xe0000000U) {
        return true;
    }
    if ((host & 0xffff0000U) == 0xa9fe0000U) {
        return true;
    }
    return false;
}
