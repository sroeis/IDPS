void DetectSynFlood(const Packet& packet, const Signature& sig) {
    if (packet.protocol != IPPROTO_TCP) return;
    
    // Check if it's a SYN packet (we'd need TCP flags in Packet, but for now we'll track all TCP)
    // SYN flood: many SYN packets from same source in short time
    
    std::string key = packet.src_ip;
    RecordEvent(key);
    
    if (CheckThreshold(key, sig.threshold_count, sig.threshold_window_seconds)) {
        std::ostringstream msg;
        msg << "SYN Flood DoS detected from " << packet.src_ip 
            << " - " << sig.threshold_count << " packets in " 
            << sig.threshold_window_seconds << " seconds";
        
        TakeAction(sig, packet.src_ip, msg.str());
    }
}