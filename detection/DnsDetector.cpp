#include "DnsDetector.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <sstream>
#include "DetectionUtils.h"

namespace {
struct ParsedDns {
    bool is_query = false;
    uint16_t txid = 0;
    uint16_t qtype = 0;
    std::string question;
};

bool parseDnsQuestion(const Packet& packet, ParsedDns& parsed)
{
    if (packet.payload_len < 12) {
        return false;
    }

    const auto* data = packet.payload.data();
    parsed.txid = static_cast<uint16_t>((data[0] << 8) | data[1]);
    const uint16_t flags = static_cast<uint16_t>((data[2] << 8) | data[3]);
    parsed.is_query = (flags & 0x8000U) == 0;
    const uint16_t qdcount = static_cast<uint16_t>((data[4] << 8) | data[5]);
    if (qdcount == 0) {
        return false;
    }

    size_t offset = 12;
    std::ostringstream name;
    while (offset < packet.payload_len) {
        const uint8_t label_len = data[offset++];
        if (label_len == 0) {
            break;
        }
        if ((label_len & 0xc0U) != 0 || offset + label_len > packet.payload_len) {
            return false;
        }
        if (name.tellp() > 0) {
            name << '.';
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            name << static_cast<char>(data[offset + i]);
        }
        offset += label_len;
    }

    if (offset + 4 > packet.payload_len) {
        return false;
    }

    parsed.qtype = static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
    parsed.question = name.str();
    return !parsed.question.empty();
}

std::string dnsKey(uint16_t txid, uint16_t local_port, const std::string& question, uint16_t qtype)
{
    std::ostringstream out;
    out << txid << '|' << local_port << '|' << question << '|' << qtype;
    return out.str();
}

Finding buildDnsFinding(const Packet& packet, const DetectionContext& context, const ParsedDns& parsed, int confidence, const std::string& reason)
{
    Finding finding;
    finding.attack_id = 4;
    finding.alert_type = "DNS_SPOOFING";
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
    msg << "DNS spoofing detected from " << packet.src_ip << ": " << reason
        << " for question " << parsed.question;
    finding.message = msg.str();

    std::ostringstream evidence;
    evidence << '{'
             << "\"reason\":" << QuoteJson(reason) << ','
             << "\"src_ip\":" << QuoteJson(packet.src_ip) << ','
             << "\"dst_ip\":" << QuoteJson(packet.dst_ip) << ','
             << "\"question\":" << QuoteJson(parsed.question) << ','
             << "\"qtype\":" << parsed.qtype << ','
             << "\"txid\":" << parsed.txid
             << '}';
    finding.evidence_json = evidence.str();
    return finding;
}
}

std::vector<Finding> DnsDetector::Process(const Packet& packet, DetectionContext& context, const Signature&)
{
    std::vector<Finding> findings;
    if (packet.protocol != IPPROTO_UDP || (packet.src_port != 53 && packet.dst_port != 53)) {
        return findings;
    }

    ParsedDns parsed;
    if (!parseDnsQuestion(packet, parsed)) {
        return findings;
    }

    const auto now = std::chrono::steady_clock::now();
    for (auto it = outstanding_queries_.begin(); it != outstanding_queries_.end();) {
        if (now - it->second.seen_at > std::chrono::seconds(30)) {
            it = outstanding_queries_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = recent_responses_.begin(); it != recent_responses_.end();) {
        if (now - it->second.seen_at > std::chrono::seconds(10)) {
            it = recent_responses_.erase(it);
        } else {
            ++it;
        }
    }

    const uint16_t local_port = parsed.is_query ? packet.src_port : packet.dst_port;
    const std::string key = dnsKey(parsed.txid, local_port, parsed.question, parsed.qtype);

    if (parsed.is_query && packet.dst_port == 53) {
        outstanding_queries_[key] = OutstandingQuery{parsed.question, parsed.qtype, packet.src_port, packet.dst_ip, now};
        return findings;
    }

    const bool trusted_resolver = ContainsString(context.network.trusted_dns_servers, packet.src_ip);
    const auto outstanding_it = outstanding_queries_.find(key);
    if (outstanding_it == outstanding_queries_.end()) {
        findings.push_back(buildDnsFinding(packet, context, parsed, 82, "response without matching observed query"));
        return findings;
    }

    const OutstandingQuery& outstanding = outstanding_it->second;
    if (packet.src_ip != outstanding.resolver_ip) {
        findings.push_back(buildDnsFinding(packet, context, parsed, 88, "response from unexpected resolver"));
    } else if (!trusted_resolver && !context.network.trusted_dns_servers.empty()) {
        findings.push_back(buildDnsFinding(packet, context, parsed, 90, "response from untrusted resolver"));
    }

    auto recent_it = recent_responses_.find(key);
    if (recent_it != recent_responses_.end() && recent_it->second.responder_ip != packet.src_ip) {
        findings.push_back(buildDnsFinding(packet, context, parsed, 95, "multiple conflicting resolvers answered the same query"));
    }

    recent_responses_[key] = RecentResponse{packet.src_ip, now};
    outstanding_queries_.erase(outstanding_it);
    return findings;
}
