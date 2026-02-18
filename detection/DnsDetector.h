void DetectDnsHijacking(const Packet& packet, const Signature& sig) {
    if (packet.protocol != IPPROTO_UDP) return;
    
    // DNS uses port 53
    if (packet.dst_port != 53 && packet.src_port != 53) return;
    
    // Basic detection: suspicious DNS activity from non-standard sources
    // This is a simplified version - real DNS hijacking detection is more complex
    std::string key = packet.src_ip + ":dns";
    RecordEvent(key);
    
    if (CheckThreshold(key, sig.threshold_count, sig.threshold_window_seconds)) {
        std::ostringstream msg;
        msg << "Potential DNS Hijacking detected from " << packet.src_ip;
        
        TakeAction(sig, packet.src_ip, msg.str());
    }
}