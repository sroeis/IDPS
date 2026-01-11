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

//temporary i dont really know what to do here
    struct Signature 
    {
      int id;
      std::string name;
      std::string protocol; // "TCP", "UDP", etc.

      bool isEnabled;
      std::string action;   // "ALERT" or "BLOCK" "DROP" "LOG"
      u_int16_t src_port;    // Source port to match
      uint16_t dst_port;    // Destination port to match
      int threshold_count;  // Number of events to trigger action
      int threshold_window_seconds; // Time window in seconds
    };

    std::vector<Signature> signatures_;
};