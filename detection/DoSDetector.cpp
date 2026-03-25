#include "DoSDetector.h"
#include <sstream>
#include "DetectionUtils.h"

namespace {
constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_ACK = 0x10;

void trimWindow(std::deque<std::chrono::steady_clock::time_point>& samples, const std::chrono::steady_clock::time_point& cutoff)
{
    while (!samples.empty() && samples.front() < cutoff) {
        samples.pop_front();
    }
}

Finding buildSynFloodFinding(const Packet& packet, const DetectionContext& context, const std::string& scope, size_t syn_count, size_t completion_count, int confidence)
{
    Finding finding;
    finding.attack_id = 6;
    finding.alert_type = "SYN_FLOOD";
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
    msg << "SYN flood detected on " << scope << ": syns=" << syn_count
        << ", completions=" << completion_count
        << ", source=" << packet.src_ip;
    finding.message = msg.str();

    std::ostringstream evidence;
    evidence << '{'
             << "\"scope\":" << QuoteJson(scope) << ','
             << "\"syn_count\":" << syn_count << ','
             << "\"completion_count\":" << completion_count << ','
             << "\"flags\":" << static_cast<unsigned>(packet.tcp_flags)
             << '}';
    finding.evidence_json = evidence.str();
    return finding;
}
}

std::vector<Finding> DoSDetector::Process(const Packet& packet, DetectionContext& context, const Signature& sig)
{
    std::vector<Finding> findings;
    if (packet.protocol != IPPROTO_TCP || !context.network.local_ip || packet.dst_ip != *context.network.local_ip) {
        return findings;
    }

    const auto now = std::chrono::steady_clock::now();
    const auto cutoff = now - std::chrono::seconds(sig.threshold_window_seconds);
    const std::string service_key = packet.dst_ip + ":" + std::to_string(packet.dst_port);
    const std::string source_key = packet.src_ip + "->" + service_key;

    auto& source_window = per_source_[source_key];
    auto& service_window = per_service_[service_key];
    trimWindow(source_window.syns, cutoff);
    trimWindow(source_window.completions, cutoff);
    trimWindow(service_window.syns, cutoff);
    trimWindow(service_window.completions, cutoff);

    if ((packet.tcp_flags & TCP_SYN) && !(packet.tcp_flags & TCP_ACK)) {
        source_window.syns.push_back(now);
        service_window.syns.push_back(now);
    } else if ((packet.tcp_flags & TCP_ACK) || (packet.tcp_flags & TCP_RST) || (packet.tcp_flags & TCP_FIN)) {
        source_window.completions.push_back(now);
        service_window.completions.push_back(now);
    } else {
        return findings;
    }

    const size_t source_syns = source_window.syns.size();
    const size_t source_completions = source_window.completions.size();
    const size_t service_syns = service_window.syns.size();
    const size_t service_completions = service_window.completions.size();

    if (source_syns >= static_cast<size_t>(sig.threshold_count) && source_completions * 3 < source_syns) {
        findings.push_back(buildSynFloodFinding(packet, context, source_key, source_syns, source_completions, 90));
    }
    if (service_syns >= static_cast<size_t>(sig.threshold_count * 2) && service_completions * 4 < service_syns) {
        findings.push_back(buildSynFloodFinding(packet, context, service_key, service_syns, service_completions, 84));
    }

    return findings;
}
