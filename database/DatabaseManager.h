#pragma once
#include <string>
#include <vector>
#include <postgresql/libpq-fe.h>

#define BLOCK_TYPE_IP 0
#define BLOCK_TYPE_MAC 1
#define BLOCK_TYPE_PORT 2  

class DatabaseManager {
public:
    DatabaseManager(const std::string& conninfo);
    ~DatabaseManager();

    PGconn *getConnection() { return conn; }

    bool connect();
    void disconnect();

    // Example query
    std::vector<std::string> get_ips_to_block();
    std::vector<std::string> get_macs_to_block();
    std::vector<uint16_t> get_ports_to_block();

    
    void addBlock(int type /* 0-ip,1-mac,2-port */, const std::string& value);
    bool removeBlock(int type, const std::string& value);
    void listenForNotifications();

private:
    PGconn* conn;
    std::string conninfo;
};
