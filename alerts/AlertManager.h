#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <curl/curl.h>

class AlertManager
{
public:
    AlertManager();
    ~AlertManager();

    void static SendAlert(const std::string& to_mail,const std::string& alert_message);
};