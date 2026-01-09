#pragma once
#include <iostream>
#include <string>
#include <vector>
#include "../xdp/src/Packet.h"
#include "netinet/in.h"


class SignatureEngine
{
public:
    void LoadSignatures(const std::string& filepath);
    void Proccess(Packet& packet);

private:
    struct Signature 
    {
        int id;
        std::string name;
        std::string protocol; // "TCP", "UDP", etc.
        uint16_t dst_port;    // Destination port to match
        int threshold_count;  // Number of events to trigger action
        int threshold_window_seconds; // Time window in seconds
        std::string action;   // "ALERT", "BLOCK", etc.
    };

    std::vector<Signature> signatures_;
};


/*



{
  "id" : 0,
  "name" : "ARP Spoofing",
  "IsEnabled" : true,
  "Action" : "ALERT",// or "BLOCK" "DROP" "LOG"
  //More fields idk "

}
{
  "id": 1,
  "name": "SSH Brute Force",
  "protocol": "TCP",
  "dst_port": 22,
  "threshold": {
    "count": 10,
    "window_seconds": 60
  },
  "action": "ALERT"
}

{
  "id": 2,
  "name": "UDP Flood",
  "protocol": "UDP",
  "threshold": {
    "count": 1000,
    "window_seconds": 5
  },
  "action": "BLOCK"
}

*/