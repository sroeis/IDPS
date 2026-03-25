#include "DhcpDetector.h"
#include <cstdint>
#include <sstream>
#include "DetectionUtils.h"

namespace {
struct ParsedDhcp {
    uint32_t xid = 0;
    uint8_t message_type = 0;
    std::string server_identifier;
};

bool parseDhcp(const Packet& packet, ParsedDhcp& parsed)
{
    if (packet.payload_len < 240) {
        return false;
    }

    const auto* data = packet.payload.data();
    parsed.xid = (static_cast<uint32_t>(data[4]) << 24) |
                 (static_cast<uint32_t>(data[5]) << 16) |
                 (static_cast<uint32_t>(data[6]) << 8) |
                 static_cast<uint32_t>(data[7]);

    size_t offset = 240;
    while (offset < packet.payload_len) {
        uint8_t option = data[offset++];
        if (option == 0xffU) {
            break;
        }
        if (option == 0x00U) {
            continue;
        }
        if (offset >= packet.payload_len) {
            return false;
        }
        uint8_t len = data[offset++];
        if (offset + len > packet.payload_len) {
            return false;
        }
        if (option == 53U && len >= 1) {
            parsed.message_type = data[offset];
        } else if (option == 54U && len == 4) {
            char buf[INET_ADDRSTRLEN];
            in_addr addr{};
            std::memcpy(&addr.s_addr, data + offset, 4);
            if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
                parsed.server_identifier = buf;
            }
        }
        offset += len;
    }

    return parsed.message_type != 0;
}

Finding buildDhcpFinding(const Packet& packet, const DetectionContext& context, const ParsedDhcp& parsed, int confidence, const std::string& reason)
{
    Finding finding;
    finding.attack_id = 5;
    finding.alert_type = "DHCP_SPOOFING";
    finding.confidence = confidence;
    finding.src_ip = packet.src_ip;
    finding.src_mac = packet.src_mac;
    finding.dst_ip = packet.dst_ip;
    finding.dst_mac = packet.dst_mac;
    if (!context.network.interface_name.empty()) {
        finding.interface_name = context.network.interface_name;
    }
    finding.block_ip = packet.src_ip;
    finding.block_mac = packet.src_mac;

    std::ostringstream msg;
    msg << "DHCP spoofing detected from " << packet.src_ip << ": " << reason;
    finding.message = msg.str();

    std::ostringstream evidence;
    evidence << '{'
             << "\"reason\":" << QuoteJson(reason) << ','
             << "\"server_identifier\":" << QuoteJson(parsed.server_identifier) << ','
             << "\"message_type\":" << static_cast<unsigned>(parsed.message_type) << ','
             << "\"xid\":" << parsed.xid
             << '}';
    finding.evidence_json = evidence.str();
    return finding;
}
}

std::vector<Finding> DhcpDetector::Process(const Packet& packet, DetectionContext& context, const Signature&)
{
    std::vector<Finding> findings;
    if (packet.protocol != IPPROTO_UDP) {
        return findings;
    }
    if (!((packet.src_port == 67 && packet.dst_port == 68) || (packet.src_port == 68 && packet.dst_port == 67))) {
        return findings;
    }

    ParsedDhcp parsed;
    if (!parseDhcp(packet, parsed)) {
        return findings;
    }

    const auto now = std::chrono::steady_clock::now();
    for (auto it = transactions_.begin(); it != transactions_.end();) {
        if (now - it->second.seen_at > std::chrono::seconds(30)) {
            it = transactions_.erase(it);
        } else {
            ++it;
        }
    }

    if (packet.src_port == 68 && packet.dst_port == 67) {
        transactions_[parsed.xid] = DhcpTransaction{"", now};
        return findings;
    }

    auto& transaction = transactions_[parsed.xid];
    if (transaction.seen_at.time_since_epoch().count() == 0) {
        transaction.seen_at = now;
    }

    const std::string server = !parsed.server_identifier.empty() ? parsed.server_identifier : packet.src_ip;
    if (context.network.trusted_dhcp_server && *context.network.trusted_dhcp_server != server) {
        rogue_server_counts_[server] += 1;
        findings.push_back(buildDhcpFinding(packet, context, parsed, 88, "response from non-trusted DHCP server"));
    }

    if (!transaction.first_server.empty() && transaction.first_server != server) {
        rogue_server_counts_[server] += 1;
        findings.push_back(buildDhcpFinding(packet, context, parsed, 94, "multiple DHCP servers responded to the same transaction"));
    }

    if (transaction.first_server.empty()) {
        transaction.first_server = server;
    }

    if (!context.network.trusted_dhcp_server && parsed.message_type == 5 && !server.empty()) {
        context.network.trusted_dhcp_server = server;
    }

    return findings;
}
