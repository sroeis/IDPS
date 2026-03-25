#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <curl/curl.h>
#include "DatabaseManager.h"
//SendAlert("System started successfully.");

void SendAlert(const std::string& alert_message,DatabaseManager& db);

