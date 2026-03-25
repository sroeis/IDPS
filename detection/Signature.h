#pragma once
#include <string>

struct Signature
{
    int id = 0;
    std::string name;
    std::string protocol;
    bool isEnabled = true;
    bool useDynamicThreshold = false;
    std::string action = "ALERT";
    int threshold_count = 1;
    int threshold_window_seconds = 60;
    int min_confidence = 70;
    int cooldown_seconds = 300;
};
