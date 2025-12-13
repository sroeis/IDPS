#pragma once
#include <string>
#include <vector>
#include <postgresql/libpq-fe.h>

class DatabaseManager {
public:
    DatabaseManager(const std::string& conninfo);
    ~DatabaseManager();

    bool connect();
    void disconnect();

    // Example query
    std::vector<std::string> get_ips_to_block();
    std::vector<std::string> get_macs_to_block();
    std::vector<uint16_t> get_ports_to_block();

private:
    PGconn* conn;
    std::string conninfo;
};
