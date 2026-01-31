#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <curl/curl.h>
//SendAlert("roeis239@gmail.com", "System started successfully.");

// i dont think a class is needed here so just a function will do
// maybe later we can add the class if needed
void SendAlert(const std::string& to_mail,const std::string& alert_message);
