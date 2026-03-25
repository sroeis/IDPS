#pragma once
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <postgresql/libpq-fe.h>
#include <queue>
#include <string>
#include <vector>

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
            if (PQstatus(conn) == CONNECTION_OK) {
                pool.push(conn);
            } else {
                PQfinish(conn);
            }
        }
    }

    PGconn* acquire() {
        std::unique_lock<std::mutex> lock(mutex);
        condition.wait(lock, [this] { return !pool.empty(); });
        PGconn* conn = pool.front();
        pool.pop();
        return conn;
    }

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
    struct Signature {
        int id;
        std::string name;
        std::string protocol;
        bool is_enabled;
        bool use_dynamic_threshold = false;
        std::string action;
        int threshold_count;
        int threshold_window_seconds;
        int min_confidence = 70;
        int cooldown_seconds = 300;
    };

    struct LogContext {
        std::optional<std::string> src_ip;
        std::optional<std::string> src_mac;
        std::optional<std::string> blacklist_type;
        std::optional<std::string> blacklist_value;
        std::optional<long long> dropped_packet_bucket_id;
        std::optional<long long> alert_id;
    };

    struct DetectorFinding {
        int attack_id = 0;
        int confidence = 0;
        std::string message;
        std::string evidence_json = "{}";
        std::optional<std::string> src_ip;
        std::optional<std::string> src_mac;
        std::optional<std::string> dst_ip;
        std::optional<std::string> dst_mac;
        std::optional<std::string> interface_name;
        std::optional<long long> alert_id;
    };

    struct NetworkBaseline {
        std::string interface_name;
        std::optional<std::string> local_ip;
        int prefix_length = 0;
        std::optional<std::string> local_mac;
        std::optional<std::string> gateway_ip;
        std::optional<std::string> gateway_mac;
        std::vector<std::string> trusted_dns_servers;
        std::optional<std::string> trusted_dhcp_server;
    };

    struct WifiProfile {
        long long id = -1;
        std::string interface_name;
        std::string ssid;
        std::optional<std::string> bssid;
        std::string security_mode;
        std::string channel_history;
        std::string rssi_history_summary;
        bool is_approved = false;
    };

    DatabaseManager(const std::string& conninfo, size_t pool_size = 2);
    ~DatabaseManager() = default;

    bool is_healthy();
    void listen_BlackList(std::function<void(std::string)> callback);
    void listen_Signatures(std::function<void(std::string)> callback);

    std::vector<std::string> get_ips_to_block();
    std::vector<std::string> get_macs_to_block();
    std::vector<uint16_t> get_ports_to_block();

    std::string get_email_for_alerts();
    void update_email_for_alerts(const std::string& new_email);

    long long upsertDroppedPacketBucket(
        const std::chrono::system_clock::time_point& bucket_start,
        const std::optional<std::string>& src_ip,
        const std::optional<std::string>& src_mac,
        int increment = 1);
    void upsertPacketStatsBucket(
        const std::chrono::system_clock::time_point& bucket_start,
        const std::string& src_ip,
        int packet_count);

    long long createAlert(
        const std::string& alert_type,
        const std::string& message,
        const std::optional<int>& signature_id = std::nullopt,
        const std::optional<std::string>& src_ip = std::nullopt,
        const std::optional<std::string>& src_mac = std::nullopt,
        const std::optional<std::chrono::system_clock::time_point>& bucket_start = std::nullopt,
        const std::optional<int>& packet_count = std::nullopt);
    void createLog(
        const std::string& action_type,
        const std::string& message,
        const LogContext& context = {});
    long long createDetectorFinding(const DetectorFinding& finding);

    void addBlock(int type, const std::string& value);
    bool removeBlock(int type, const std::string& value);

    std::vector<Signature> get_signatures();
    std::optional<Signature> get_signature_by_id(int id);
    std::optional<Signature> get_traffic_spike_signature();
    double get_average_packets_per_minute();
    int refresh_traffic_spike_threshold(int multiplier = 3);

    std::optional<NetworkBaseline> get_network_baseline(const std::string& interface_name);
    void upsert_network_baseline(const NetworkBaseline& baseline);
    std::vector<WifiProfile> get_wifi_profiles(const std::optional<std::string>& interface_name = std::nullopt);
    void upsert_wifi_profile(const WifiProfile& profile);

private:
    std::unique_ptr<ConnectionPool> pool;
    std::string conninfo;
};
