#include "IpDetector.h"
#include <sstream>
#include "DetectionUtils.h"

namespace {
Finding buildIpFinding(const Packet& packet, const DetectionContext& context, int confidence, const std::string& reason)
{
    Finding finding;
    finding.attack_id = 3;
    finding.alert_type = "IP_SPOOFING";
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
    msg << "IP spoofing detected from " << packet.src_ip << ": " << reason;
    finding.message = msg.str();

    std::ostringstream evidence;
    evidence << '{'
             << "\"reason\":" << QuoteJson(reason) << ','
             << "\"src_ip\":" << QuoteJson(packet.src_ip) << ','
             << "\"src_mac\":" << QuoteJson(packet.src_mac) << ','
             << "\"dst_ip\":" << QuoteJson(packet.dst_ip) << ','
             << "\"ttl\":" << static_cast<unsigned>(packet.ttl)
             << '}';
    finding.evidence_json = evidence.str();
    return finding;
}
}

std::vector<Finding> IpDetector::Process(const Packet& packet, DetectionContext& context, const Signature&)
{
    std::vector<Finding> findings;
    if (packet.eth_type != ETH_P_IP || packet.src_ip.empty()) {
        return findings;
    }

    if (context.network.local_ip && packet.src_ip == *context.network.local_ip) {
        findings.push_back(buildIpFinding(packet, context, 96, "source IP matches the monitored host"));
        return findings;
    }

    if (context.network.gateway_ip && packet.src_ip == *context.network.gateway_ip) {
        if (context.network.gateway_mac && packet.src_mac != *context.network.gateway_mac) {
            findings.push_back(buildIpFinding(packet, context, 94, "gateway IP arrived with an unexpected MAC address"));
            return findings;
        }
    }

    if (IsReservedSourceIp(packet.src_ip)) {
        findings.push_back(buildIpFinding(packet, context, 82, "reserved or invalid source address observed on the wire"));
        return findings;
    }

    const auto trusted_mac = GetTrustedMacForIp(context, packet.src_ip);
    if (trusted_mac && packet.src_mac != *trusted_mac) {
        findings.push_back(buildIpFinding(packet, context, 90, "source IP conflicts with a trusted ARP binding"));
    }

    return findings;
}
