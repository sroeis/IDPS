#include "DatabaseManager.h"
#include <algorithm>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>

namespace {
constexpr const char* TRAFFIC_SPIKE_SIGNATURE_NAME = "Traffic Spike Rate";

struct ConnGuard {
    ConnectionPool* pool;
    PGconn* conn;
    explicit ConnGuard(std::unique_ptr<ConnectionPool>& p) : pool(p.get()) { conn = pool->acquire(); }
    ~ConnGuard() { pool->release(conn); }
};

std::string toIsoTimestamp(const std::chrono::system_clock::time_point& time_point)
{
    std::time_t time_value = std::chrono::system_clock::to_time_t(time_point);
    std::tm utc_tm{};
    gmtime_r(&time_value, &utc_tm);

    std::ostringstream out;
    out << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::string buildSourceKey(const std::optional<std::string>& src_ip, const std::optional<std::string>& src_mac)
{
    return (src_ip.has_value() ? *src_ip : "-") + std::string("|") + (src_mac.has_value() ? *src_mac : "-");
}

std::optional<std::string> blockTypeToString(int type)
{
    switch (type) {
        case BLOCK_TYPE_IP:
            return std::string("ip");
        case BLOCK_TYPE_MAC:
            return std::string("mac");
        case BLOCK_TYPE_PORT:
            return std::string("port");
        default:
            return std::nullopt;
    }
}
}

DatabaseManager::DatabaseManager(const std::string& conninfo, size_t pool_size)
    : conninfo(conninfo), pool(std::make_unique<ConnectionPool>(conninfo, pool_size)) {}

bool DatabaseManager::is_healthy() {
    // Just try to acquire and release one connection to see if DB is up
    ConnGuard guard(pool);
    return (PQstatus(guard.conn) == CONNECTION_OK);
}

void DatabaseManager::listen_BlackList(std::function<void(std::string)> callback)
{
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "LISTEN blacklist_update");
    if (PQresultStatus(res) != PGRES_COMMAND_OK)
    {
        std::cerr << "LISTEN failed: " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return;
    }
    PQclear(res);

    int sock = PQsocket(guard.conn);
    while (true) {
        fd_set input_mask;
        FD_ZERO(&input_mask);
        FD_SET(sock, &input_mask);
        select(sock + 1, &input_mask, nullptr, nullptr, nullptr);
        PQconsumeInput(guard.conn);

        PGnotify* notify;
        while ((notify = PQnotifies(guard.conn)) != nullptr) {
            std::string s = notify->extra;
            PQfreemem(notify);
            callback(s);
        }
    }
}

void DatabaseManager::listen_Signatures(std::function<void(std::string)> callback)
{
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "LISTEN signature_update");
    if (PQresultStatus(res) != PGRES_COMMAND_OK)
    {
        std::cerr << "LISTEN failed: " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return;
    }
    PQclear(res);

    int sock = PQsocket(guard.conn);
    while (true) {
        fd_set input_mask;
        FD_ZERO(&input_mask);
        FD_SET(sock, &input_mask);
        select(sock + 1, &input_mask, nullptr, nullptr, nullptr);
        PQconsumeInput(guard.conn);

        PGnotify* notify;
        while ((notify = PQnotifies(guard.conn)) != nullptr) {
            std::string s = notify->extra;
            PQfreemem(notify);
            callback(s);
        }
    }
}

std::vector<std::string> DatabaseManager::get_ips_to_block() {
    std::vector<std::string> result;
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "SELECT value FROM blacklist WHERE entrytype = 'ip';");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(IP): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        result.push_back(PQgetvalue(res, i, 0));
    }

    PQclear(res);
    return result;
}

std::vector<std::string> DatabaseManager::get_macs_to_block()
{
    std::vector<std::string> result;
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "SELECT value FROM blacklist WHERE entrytype = 'mac';");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(MAC): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        result.push_back(PQgetvalue(res, i, 0));
    }

    PQclear(res);
    return result;
}

std::vector<uint16_t> DatabaseManager::get_ports_to_block()
{
    std::vector<uint16_t> result;
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "SELECT value FROM blacklist WHERE entrytype = 'port';");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(PORT): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        result.push_back(static_cast<uint16_t>(std::stoi(PQgetvalue(res, i, 0))));
    }

    PQclear(res);
    return result;
}

std::string DatabaseManager::get_email_for_alerts()
{
    std::string result;
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "SELECT email FROM profile WHERE id = 1;");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(EMAIL): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    if (PQntuples(res) > 0) {
        result = PQgetvalue(res, 0, 0);
    }

    PQclear(res);
    return result;
}

void DatabaseManager::update_email_for_alerts(const std::string& new_email)
{
    ConnGuard guard(pool);
    const char* query =
        "INSERT INTO profile (id, email) VALUES (1, $1) "
        "ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email;";
    const char* paramValues[1] = { new_email.c_str() };

    PGresult* res = PQexecParams(
        guard.conn,
        query,
        1,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Query failed(EMAIL Update): " << PQerrorMessage(guard.conn) << std::endl;
    }

    PQclear(res);
}

long long DatabaseManager::upsertDroppedPacketBucket(
    const std::chrono::system_clock::time_point& bucket_start,
    const std::optional<std::string>& src_ip,
    const std::optional<std::string>& src_mac,
    int increment)
{
    ConnGuard guard(pool);
    const std::string bucket = toIsoTimestamp(bucket_start);
    const std::string source_key = buildSourceKey(src_ip, src_mac);
    const std::string increment_str = std::to_string(increment);

    const char* paramValues[5] = {
        bucket.c_str(),
        source_key.c_str(),
        src_ip ? src_ip->c_str() : nullptr,
        src_mac ? src_mac->c_str() : nullptr,
        increment_str.c_str(),
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO dropped_packets (bucket_start, source_key, src_ip, src_mac, drop_count) "
        "VALUES ($1::timestamptz, $2, $3::inet, $4::macaddr, $5::integer) "
        "ON CONFLICT (bucket_start, source_key) DO UPDATE SET "
        "drop_count = dropped_packets.drop_count + EXCLUDED.drop_count, "
        "updated_at = NOW() "
        "RETURNING id;",
        5,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    long long id = -1;
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Insert failed (dropped_packets): " << PQerrorMessage(guard.conn) << std::endl;
    } else if (PQntuples(res) > 0) {
        id = std::stoll(PQgetvalue(res, 0, 0));
    }

    PQclear(res);
    return id;
}

void DatabaseManager::upsertPacketStatsBucket(
    const std::chrono::system_clock::time_point& bucket_start,
    const std::string& src_ip,
    int packet_count)
{
    ConnGuard guard(pool);
    const std::string bucket = toIsoTimestamp(bucket_start);
    const std::string source_key = src_ip;
    const std::string count_str = std::to_string(packet_count);

    const char* paramValues[4] = {
        bucket.c_str(),
        source_key.c_str(),
        src_ip.c_str(),
        count_str.c_str(),
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO packet_stats (bucket_start, source_key, src_ip, packet_count) "
        "VALUES ($1::timestamptz, $2, $3::inet, $4::integer) "
        "ON CONFLICT (bucket_start, source_key) DO UPDATE SET "
        "packet_count = packet_stats.packet_count + EXCLUDED.packet_count, "
        "updated_at = NOW();",
        4,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Insert failed (packet_stats): " << PQerrorMessage(guard.conn) << std::endl;
    }

    PQclear(res);
}

long long DatabaseManager::createAlert(
    const std::string& alert_type,
    const std::string& message,
    const std::optional<int>& signature_id,
    const std::optional<std::string>& src_ip,
    const std::optional<std::string>& src_mac,
    const std::optional<std::chrono::system_clock::time_point>& bucket_start,
    const std::optional<int>& packet_count)
{
    ConnGuard guard(pool);
    const std::optional<std::string> bucket = bucket_start ? std::optional<std::string>(toIsoTimestamp(*bucket_start)) : std::nullopt;
    const std::optional<std::string> signature = signature_id ? std::optional<std::string>(std::to_string(*signature_id)) : std::nullopt;
    const std::optional<std::string> packet_count_str = packet_count ? std::optional<std::string>(std::to_string(*packet_count)) : std::nullopt;

    const char* paramValues[7] = {
        signature ? signature->c_str() : nullptr,
        alert_type.c_str(),
        message.c_str(),
        src_ip ? src_ip->c_str() : nullptr,
        src_mac ? src_mac->c_str() : nullptr,
        bucket ? bucket->c_str() : nullptr,
        packet_count_str ? packet_count_str->c_str() : nullptr,
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO alerts (signature_id, alert_type, message, src_ip, src_mac, bucket_start, packet_count) "
        "VALUES ($1::integer, $2, $3, $4::inet, $5::macaddr, $6::timestamptz, $7::integer) "
        "RETURNING id;",
        7,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    long long alert_id = -1;
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Insert failed (alerts): " << PQerrorMessage(guard.conn) << std::endl;
    } else if (PQntuples(res) > 0) {
        alert_id = std::stoll(PQgetvalue(res, 0, 0));
    }

    PQclear(res);
    return alert_id;
}

void DatabaseManager::createLog(const std::string& action_type, const std::string& message, const LogContext& context)
{
    ConnGuard guard(pool);
    const std::optional<std::string> dropped_bucket_id = context.dropped_packet_bucket_id ? std::optional<std::string>(std::to_string(*context.dropped_packet_bucket_id)) : std::nullopt;
    const std::optional<std::string> alert_id = context.alert_id ? std::optional<std::string>(std::to_string(*context.alert_id)) : std::nullopt;

    const char* paramValues[8] = {
        action_type.c_str(),
        message.c_str(),
        context.src_ip ? context.src_ip->c_str() : nullptr,
        context.src_mac ? context.src_mac->c_str() : nullptr,
        context.blacklist_type ? context.blacklist_type->c_str() : nullptr,
        context.blacklist_value ? context.blacklist_value->c_str() : nullptr,
        dropped_bucket_id ? dropped_bucket_id->c_str() : nullptr,
        alert_id ? alert_id->c_str() : nullptr,
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO logs (action_type, message, src_ip, src_mac, blacklist_type, blacklist_value, dropped_packet_bucket_id, alert_id) "
        "VALUES ($1, $2, $3::inet, $4::macaddr, $5, $6, $7::bigint, $8::bigint);",
        8,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Insert failed (logs): " << PQerrorMessage(guard.conn) << std::endl;
    }

    PQclear(res);
}

void DatabaseManager::addBlock(int type, const std::string& value)
{
    auto block_type = blockTypeToString(type);
    if (!block_type) {
        std::cerr << "Invalid block type" << std::endl;
        return;
    }

    ConnGuard guard(pool);
    const char* paramValues[2] = { block_type->c_str(), value.c_str() };
    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO blacklist(entrytype, value) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING entrytype, value;",
        2,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Insert failed: " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return;
    }

    if (PQntuples(res) > 0) {
        LogContext context;
        context.blacklist_type = *block_type;
        context.blacklist_value = value;
        if (*block_type == "ip") context.src_ip = value;
        if (*block_type == "mac") context.src_mac = value;
        createLog("BLOCK_ADDED", "Added block for " + *block_type + " " + value, context);
    }

    PQclear(res);
}

bool DatabaseManager::removeBlock(int type, const std::string& value)
{
    auto block_type = blockTypeToString(type);
    if (!block_type) {
        std::cerr << "Invalid block type" << std::endl;
        return false;
    }

    ConnGuard guard(pool);
    const char* paramValues[2] = { block_type->c_str(), value.c_str() };
    PGresult* res = PQexecParams(
        guard.conn,
        "DELETE FROM blacklist WHERE entrytype = $1 AND value = $2 RETURNING entrytype, value;",
        2,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Delete failed: " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return false;
    }

    bool removed = PQntuples(res) > 0;
    PQclear(res);

    if (removed) {
        LogContext context;
        context.blacklist_type = *block_type;
        context.blacklist_value = value;
        if (*block_type == "ip") context.src_ip = value;
        if (*block_type == "mac") context.src_mac = value;
        createLog("BLOCK_REMOVED", "Removed block for " + *block_type + " " + value, context);
    }

    return removed;
}

std::vector<DatabaseManager::Signature> DatabaseManager::get_signatures() {
    std::vector<Signature> result;
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, "SELECT id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds FROM signatures;");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (signatures): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        Signature sig;
        sig.id = std::stoi(PQgetvalue(res, i, 0));
        sig.name = PQgetvalue(res, i, 1) ? PQgetvalue(res, i, 1) : "";
        sig.protocol = PQgetisnull(res, i, 2) ? "" : PQgetvalue(res, i, 2);
        sig.is_enabled = (PQgetvalue(res, i, 3)[0] == 't');
        sig.action = PQgetvalue(res, i, 4) ? PQgetvalue(res, i, 4) : "ALERT";
        sig.threshold_count = std::stoi(PQgetvalue(res, i, 5));
        sig.threshold_window_seconds = std::stoi(PQgetvalue(res, i, 6));
        result.push_back(sig);
    }

    PQclear(res);
    return result;
}

std::optional<DatabaseManager::Signature> DatabaseManager::get_traffic_spike_signature()
{
    ConnGuard guard(pool);
    const char* paramValues[1] = { TRAFFIC_SPIKE_SIGNATURE_NAME };
    PGresult* res = PQexecParams(
        guard.conn,
        "SELECT id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds "
        "FROM signatures WHERE name = $1 LIMIT 1;",
        1,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (traffic_spike_signature): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return std::nullopt;
    }

    if (PQntuples(res) == 0) {
        PQclear(res);
        return std::nullopt;
    }

    Signature sig;
    sig.id = std::stoi(PQgetvalue(res, 0, 0));
    sig.name = PQgetvalue(res, 0, 1) ? PQgetvalue(res, 0, 1) : "";
    sig.protocol = PQgetisnull(res, 0, 2) ? "" : PQgetvalue(res, 0, 2);
    sig.is_enabled = (PQgetvalue(res, 0, 3)[0] == 't');
    sig.action = PQgetvalue(res, 0, 4) ? PQgetvalue(res, 0, 4) : "ALERT";
    sig.threshold_count = std::stoi(PQgetvalue(res, 0, 5));
    sig.threshold_window_seconds = std::stoi(PQgetvalue(res, 0, 6));

    PQclear(res);
    return sig;
}

double DatabaseManager::get_average_packets_per_minute()
{
    ConnGuard guard(pool);
    PGresult* res = PQexec(
        guard.conn,
        "SELECT COALESCE(AVG(bucket_total), 0) "
        "FROM ("
        "  SELECT bucket_start, SUM(packet_count)::double precision AS bucket_total "
        "  FROM packet_stats GROUP BY bucket_start ORDER BY bucket_start DESC LIMIT 20"
        ") bucket_totals;"
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (average_packets_per_minute): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return 0.0;
    }

    double average = 0.0;
    if (PQntuples(res) > 0 && !PQgetisnull(res, 0, 0)) {
        average = std::stod(PQgetvalue(res, 0, 0));
    }

    PQclear(res);
    return average;
}

int DatabaseManager::refresh_traffic_spike_threshold(int multiplier)
{
    auto signature = get_traffic_spike_signature();
    if (!signature) {
        return 0;
    }

    const double average = get_average_packets_per_minute();
    const int threshold = std::max(1, static_cast<int>(average * multiplier));

    ConnGuard guard(pool);
    const std::string threshold_str = std::to_string(threshold);
    const char* paramValues[2] = { threshold_str.c_str(), TRAFFIC_SPIKE_SIGNATURE_NAME };
    PGresult* res = PQexecParams(
        guard.conn,
        "UPDATE signatures SET threshold_count = $1::integer, updated_at = NOW() WHERE name = $2;",
        2,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Update failed (traffic_spike_threshold): " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return 0;
    }

    PQclear(res);
    return threshold;
}
