#pragma once
#include <iostream>
#include <string>
struct Signature
{
    int id;
    std::string name;
    std::string protocol;  // "TCP", "UDP", "ICMP", "ARP", or empty for all
    bool isEnabled;
    bool useDynamicThreshold = false;
    std::string action;    // "ALERT", "BLOCK", "DROP", "LOG"
    int threshold_count;
    int threshold_window_seconds;
};