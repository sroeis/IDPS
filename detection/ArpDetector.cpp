#include "ArpDetector.h"
#include <algorithm>
#include <sstream>
#include "DetectionUtils.h"

namespace {
Finding buildArpFinding(const Packet& packet, const DetectionContext& context, const std::string& previous_mac, int confidence, int conflict_count)
{
    Finding finding;
    finding.attack_id = 1;
    finding.alert_type = "ARP_SPOOFING";
    finding.confidence = confidence;
    finding.src_ip = packet.arp_sender_ip;
    finding.src_mac = packet.arp_sender_mac;
    finding.dst_ip = packet.arp_target_ip;
    finding.dst_mac = packet.arp_target_mac;
    if (!context.network.interface_name.empty()) {
        finding.interface_name = context.network.interface_name;
    }
    finding.block_ip = packet.arp_sender_ip;
    finding.block_mac = packet.arp_sender_mac;

    std::ostringstream msg;
    msg << "ARP spoofing detected for IP " << packet.arp_sender_ip
        << ": trusted MAC " << previous_mac
        << ", observed MAC " << packet.arp_sender_mac
        << ", confidence " << confidence
        << ", conflicts " << conflict_count;
    finding.message = msg.str();

    std::ostringstream evidence;
    evidence << "{"
             << "\"sender_ip\":" << QuoteJson(packet.arp_sender_ip) << ","
             << "\"sender_mac\":" << QuoteJson(packet.arp_sender_mac) << ","
             << "\"trusted_mac\":" << QuoteJson(previous_mac) << ","
             << "\"target_ip\":" << QuoteJson(packet.arp_target_ip) << ","
             << "\"opcode\":" << packet.arp_opcode << ","
             << "\"conflict_count\":" << conflict_count
             << "}";
    finding.evidence_json = evidence.str();
    return finding;
}
}

void ArpDetector::promoteBinding(ArpBinding& binding, bool trusted, bool gateway_binding)
{
    binding.confidence = std::min(100, binding.confidence + (trusted ? 20 : 10));
    binding.trusted = trusted || binding.confidence >= 80;
    binding.gateway_binding = binding.gateway_binding || gateway_binding;
}

void ArpDetector::ObserveIpTraffic(const Packet& packet, DetectionContext& context)
{
    if (packet.src_ip.empty() || packet.src_mac.empty()) {
        return;
    }

    auto& binding = context.arp_bindings[packet.src_ip];
    if (binding.ip.empty()) {
        binding.ip = packet.src_ip;
        binding.mac = packet.src_mac;
        binding.confidence = 55;
        binding.first_seen = std::chrono::steady_clock::now();
    }

    if (binding.mac == packet.src_mac) {
        binding.last_seen = std::chrono::steady_clock::now();
        promoteBinding(binding, binding.trusted, binding.gateway_binding);
    }
}

std::vector<Finding> ArpDetector::Process(const Packet& packet, DetectionContext& context, const Signature&)
{
    std::vector<Finding> findings;
    if (packet.eth_type != ETH_P_ARP || packet.arp_sender_ip.empty() || packet.arp_sender_mac.empty()) {
        return findings;
    }

    const auto now = std::chrono::steady_clock::now();
    auto& binding = context.arp_bindings[packet.arp_sender_ip];
    const bool is_gateway_ip = context.network.gateway_ip && *context.network.gateway_ip == packet.arp_sender_ip;

    if (binding.ip.empty()) {
        binding.ip = packet.arp_sender_ip;
        binding.mac = packet.arp_sender_mac;
        binding.first_seen = now;
        binding.last_seen = now;
        binding.confidence = is_gateway_ip ? 90 : (packet.arp_opcode == 2 ? 55 : 45);
        binding.trusted = is_gateway_ip;
        binding.gateway_binding = is_gateway_ip;
        if (is_gateway_ip && !context.network.gateway_mac) {
            context.network.gateway_mac = packet.arp_sender_mac;
        }
        return findings;
    }

    binding.last_seen = now;
    if (binding.mac == packet.arp_sender_mac) {
        promoteBinding(binding, binding.trusted || is_gateway_ip, binding.gateway_binding || is_gateway_ip);
        if (is_gateway_ip && !context.network.gateway_mac) {
            context.network.gateway_mac = packet.arp_sender_mac;
        }
        return findings;
    }

    binding.conflict_count += 1;
    repeated_conflicts_[packet.arp_sender_ip] += 1;
    int confidence = 65;
    if (is_gateway_ip || binding.gateway_binding) {
        confidence = 95;
    } else if (binding.trusted) {
        confidence = 88;
    } else {
        confidence = std::min(85, 60 + repeated_conflicts_[packet.arp_sender_ip] * 8);
    }

    findings.push_back(buildArpFinding(packet, context, binding.mac, confidence, repeated_conflicts_[packet.arp_sender_ip]));
    return findings;
}
