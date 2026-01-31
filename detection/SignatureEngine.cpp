#include "SignatureEngine.h"

void SignatureEngine::LoadSignatures()
{
    
}

void SignatureEngine::Proccess(Packet &packet)
{

    if(packet.eth_type == 0x0806) // ARP packet
    {
        // Detect ARP Spoofing
        if(DoesSignatureExist(ATTACK_ARP_SPOOFING))
        {
            // Simple ARP spoofing detection logic (placeholder)
            std::cout << "ARP Spoofing detection logic for packet: " << packet.to_string() << std::endl;
            // Implement actual detection logic here
        }
    }
    else if(packet.eth_type == 0x0800) // IP packet
    {
        switch (packet.protocol)
        {
        case IPPROTO_TCP:
            // TCP related signature processing
            break;
        case IPPROTO_UDP:
            // UDP related signature processing
            break;
        case IPPROTO_ICMP:
            // ICMP related signature processing
            break; 
        default:
            break;
        }
    }
}


bool SignatureEngine::DoesSignatureExist(int id)
{
    auto it = signatures_.find(id);
    return it != signatures_.end() && it->second.isEnabled;
}