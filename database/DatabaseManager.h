#pragma once
#include <string>
#include <vector>
#include <queue>
#include <mutex>
#include <functional>
#include <condition_variable>
#include <postgresql/libpq-fe.h>

#define BLOCK_TYPE_IP 0
#define BLOCK_TYPE_MAC 1
#define BLOCK_TYPE_PORT 2  

class ConnectionPool {
public:
    ConnectionPool(const std::string& conn_info, size_t pool_size) 
    {
        for (size_t i = 0; i < pool_size; ++i) 
        {
            PGconn* conn = PQconnectdb(conn_info.c_str());

            if (PQstatus(conn) == CONNECTION_OK) 
            {
                pool.push(conn);
            } else 
            {
                PQfinish(conn);
            }
        }
    }

    // Get a connection from the pool (blocks if none available)
    PGconn* acquire() {
        std::unique_lock<std::mutex> lock(mutex);
        condition.wait(lock, [this] { return !pool.empty(); });
        
        PGconn* conn = pool.front();
        pool.pop();
        return conn;
    }

    // Return the connection to the pool
    void release(PGconn* conn) {
        std::unique_lock<std::mutex> lock(mutex);
        pool.push(conn);
        lock.unlock();
        condition.notify_one();
    }

    ~ConnectionPool() {
        while (!pool.empty()) {
            PQfinish(pool.front());
            pool.pop();
        }
    }

private:
    std::queue<PGconn*> pool;
    std::mutex mutex;
    std::condition_variable condition;
};

class DatabaseManager {
public:
    DatabaseManager(const std::string& conninfo, size_t pool_size = 2);
    ~DatabaseManager() = default;


    bool is_healthy();
    void listen_BlackList(std::function<void(std::string)> callback);
    void listen_Signatures(std::function<void(std::string)> callback);

    // Example query
    std::vector<std::string> get_ips_to_block();
    std::vector<std::string> get_macs_to_block();
    std::vector<uint16_t> get_ports_to_block();

    std::string get_email_for_alerts();
    void update_email_for_alerts(const std::string& new_email);

    // Insert a dropped packet (minimal info) into dropped_packets
    void addDroppedPacket(const std::string& src_ip);
    
    void addBlock(int type /* 0-ip,1-mac,2-port */, const std::string& value);
    bool removeBlock(int type, const std::string& value);
    
    // Signature management
    struct Signature {
        int id;
        std::string name;
        std::string protocol;
        bool is_enabled;
        std::string action;
        int threshold_count;
        int threshold_window_seconds;
    };
    std::vector<Signature> get_signatures();


private:
    std::unique_ptr<ConnectionPool> pool;
    std::string conninfo;
};
