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

std::vector<std::string> splitCsv(const std::string& input)
{
    std::vector<std::string> parts;
    std::stringstream ss(input);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (!item.empty()) {
            parts.push_back(item);
        }
    }
    return parts;
}

std::string joinCsv(const std::vector<std::string>& values)
{
    std::ostringstream out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) {
            out << ',';
        }
        out << values[i];
    }
    return out.str();
}

DatabaseManager::Signature signatureFromResult(PGresult* res, int row)
{
    DatabaseManager::Signature sig;
    sig.id = std::stoi(PQgetvalue(res, row, 0));
    sig.name = PQgetvalue(res, row, 1) ? PQgetvalue(res, row, 1) : "";
    sig.protocol = PQgetisnull(res, row, 2) ? "" : PQgetvalue(res, row, 2);
    sig.is_enabled = (PQgetvalue(res, row, 3)[0] == 't');
    sig.use_dynamic_threshold = (PQgetvalue(res, row, 4)[0] == 't');
    sig.action = PQgetvalue(res, row, 5) ? PQgetvalue(res, row, 5) : "ALERT";
    sig.threshold_count = std::stoi(PQgetvalue(res, row, 6));
    sig.threshold_window_seconds = std::stoi(PQgetvalue(res, row, 7));
    sig.min_confidence = PQgetisnull(res, row, 8) ? 70 : std::stoi(PQgetvalue(res, row, 8));
    sig.cooldown_seconds = PQgetisnull(res, row, 9) ? 300 : std::stoi(PQgetvalue(res, row, 9));
    return sig;
}
}

DatabaseManager::DatabaseManager(const std::string& conninfo, size_t pool_size)
    : conninfo(conninfo), pool(std::make_unique<ConnectionPool>(conninfo, pool_size)) {}

bool DatabaseManager::is_healthy() {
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

long long DatabaseManager::createDetectorFinding(const DetectorFinding& finding)
{
    ConnGuard guard(pool);
    const std::string attack_id = std::to_string(finding.attack_id);
    const std::string confidence = std::to_string(finding.confidence);

    const char* paramValues[9] = {
        attack_id.c_str(),
        confidence.c_str(),
        finding.message.c_str(),
        finding.evidence_json.c_str(),
        finding.src_ip ? finding.src_ip->c_str() : nullptr,
        finding.src_mac ? finding.src_mac->c_str() : nullptr,
        finding.dst_ip ? finding.dst_ip->c_str() : nullptr,
        finding.dst_mac ? finding.dst_mac->c_str() : nullptr,
        finding.interface_name ? finding.interface_name->c_str() : nullptr,
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO detector_findings (attack_id, confidence, message, evidence_json, src_ip, src_mac, dst_ip, dst_mac, interface_name) "
        "VALUES ($1::integer, $2::integer, $3, $4::jsonb, $5::inet, $6::macaddr, $7::inet, $8::macaddr, $9) "
        "RETURNING id;",
        9,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    long long finding_id = -1;
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Insert failed (detector_findings): " << PQerrorMessage(guard.conn) << std::endl;
    } else if (PQntuples(res) > 0) {
        finding_id = std::stoll(PQgetvalue(res, 0, 0));
    }
    PQclear(res);
    return finding_id;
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
    PGresult* res = PQexec(guard.conn, "SELECT id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds, min_confidence, cooldown_seconds FROM signatures;");

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (signatures): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        result.push_back(signatureFromResult(res, i));
    }

    PQclear(res);
    return result;
}

std::optional<DatabaseManager::Signature> DatabaseManager::get_signature_by_id(int id)
{
    ConnGuard guard(pool);
    const std::string id_str = std::to_string(id);
    const char* paramValues[1] = { id_str.c_str() };
    PGresult* res = PQexecParams(
        guard.conn,
        "SELECT id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds, min_confidence, cooldown_seconds "
        "FROM signatures WHERE id = $1::integer LIMIT 1;",
        1,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (signature_by_id): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return std::nullopt;
    }

    if (PQntuples(res) == 0) {
        PQclear(res);
        return std::nullopt;
    }

    Signature sig = signatureFromResult(res, 0);
    PQclear(res);
    return sig;
}

std::optional<DatabaseManager::Signature> DatabaseManager::get_traffic_spike_signature()
{
    ConnGuard guard(pool);
    const char* paramValues[1] = { TRAFFIC_SPIKE_SIGNATURE_NAME };
    PGresult* res = PQexecParams(
        guard.conn,
        "SELECT id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds, min_confidence, cooldown_seconds "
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

    Signature sig = signatureFromResult(res, 0);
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
    return std::max(1, static_cast<int>(average * multiplier));
}

std::optional<DatabaseManager::NetworkBaseline> DatabaseManager::get_network_baseline(const std::string& interface_name)
{
    ConnGuard guard(pool);
    const char* paramValues[1] = { interface_name.c_str() };
    PGresult* res = PQexecParams(
        guard.conn,
        "SELECT interface_name, local_ip::text, prefix_length, local_mac::text, gateway_ip::text, gateway_mac::text, trusted_dns_servers, trusted_dhcp_server::text "
        "FROM network_baselines WHERE interface_name = $1 LIMIT 1;",
        1,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (network_baseline): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return std::nullopt;
    }

    if (PQntuples(res) == 0) {
        PQclear(res);
        return std::nullopt;
    }

    NetworkBaseline baseline;
    baseline.interface_name = PQgetvalue(res, 0, 0) ? PQgetvalue(res, 0, 0) : "";
    if (!PQgetisnull(res, 0, 1)) baseline.local_ip = PQgetvalue(res, 0, 1);
    baseline.prefix_length = PQgetisnull(res, 0, 2) ? 0 : std::stoi(PQgetvalue(res, 0, 2));
    if (!PQgetisnull(res, 0, 3)) baseline.local_mac = PQgetvalue(res, 0, 3);
    if (!PQgetisnull(res, 0, 4)) baseline.gateway_ip = PQgetvalue(res, 0, 4);
    if (!PQgetisnull(res, 0, 5)) baseline.gateway_mac = PQgetvalue(res, 0, 5);
    if (!PQgetisnull(res, 0, 6)) baseline.trusted_dns_servers = splitCsv(PQgetvalue(res, 0, 6));
    if (!PQgetisnull(res, 0, 7)) baseline.trusted_dhcp_server = PQgetvalue(res, 0, 7);

    PQclear(res);
    return baseline;
}

void DatabaseManager::upsert_network_baseline(const NetworkBaseline& baseline)
{
    ConnGuard guard(pool);
    const std::string prefix = std::to_string(baseline.prefix_length);
    const std::string trusted_dns = joinCsv(baseline.trusted_dns_servers);

    const char* paramValues[8] = {
        baseline.interface_name.c_str(),
        baseline.local_ip ? baseline.local_ip->c_str() : nullptr,
        prefix.c_str(),
        baseline.local_mac ? baseline.local_mac->c_str() : nullptr,
        baseline.gateway_ip ? baseline.gateway_ip->c_str() : nullptr,
        baseline.gateway_mac ? baseline.gateway_mac->c_str() : nullptr,
        trusted_dns.empty() ? nullptr : trusted_dns.c_str(),
        baseline.trusted_dhcp_server ? baseline.trusted_dhcp_server->c_str() : nullptr,
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO network_baselines (interface_name, local_ip, prefix_length, local_mac, gateway_ip, gateway_mac, trusted_dns_servers, trusted_dhcp_server) "
        "VALUES ($1, $2::inet, $3::integer, $4::macaddr, $5::inet, $6::macaddr, $7, $8::inet) "
        "ON CONFLICT (interface_name) DO UPDATE SET "
        "local_ip = EXCLUDED.local_ip, prefix_length = EXCLUDED.prefix_length, local_mac = EXCLUDED.local_mac, "
        "gateway_ip = EXCLUDED.gateway_ip, gateway_mac = EXCLUDED.gateway_mac, trusted_dns_servers = EXCLUDED.trusted_dns_servers, "
        "trusted_dhcp_server = COALESCE(EXCLUDED.trusted_dhcp_server, network_baselines.trusted_dhcp_server), updated_at = NOW();",
        8,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Upsert failed (network_baselines): " << PQerrorMessage(guard.conn) << std::endl;
    }
    PQclear(res);
}

std::vector<DatabaseManager::WifiProfile> DatabaseManager::get_wifi_profiles(const std::optional<std::string>& interface_name)
{
    std::vector<WifiProfile> profiles;
    ConnGuard guard(pool);
    PGresult* res = nullptr;
    if (interface_name) {
        const char* paramValues[1] = { interface_name->c_str() };
        res = PQexecParams(
            guard.conn,
            "SELECT id, interface_name, ssid, bssid::text, security_mode, channel_history, rssi_history_summary, is_approved "
            "FROM wifi_profiles WHERE interface_name = $1 ORDER BY is_approved DESC, ssid, bssid;",
            1,
            nullptr,
            paramValues,
            nullptr,
            nullptr,
            0
        );
    } else {
        res = PQexec(
            guard.conn,
            "SELECT id, interface_name, ssid, bssid::text, security_mode, channel_history, rssi_history_summary, is_approved "
            "FROM wifi_profiles ORDER BY interface_name, is_approved DESC, ssid, bssid;"
        );
    }

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed (wifi_profiles): " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return profiles;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; ++i) {
        WifiProfile profile;
        profile.id = std::stoll(PQgetvalue(res, i, 0));
        profile.interface_name = PQgetvalue(res, i, 1) ? PQgetvalue(res, i, 1) : "";
        profile.ssid = PQgetvalue(res, i, 2) ? PQgetvalue(res, i, 2) : "";
        if (!PQgetisnull(res, i, 3)) profile.bssid = PQgetvalue(res, i, 3);
        profile.security_mode = PQgetisnull(res, i, 4) ? "" : PQgetvalue(res, i, 4);
        profile.channel_history = PQgetisnull(res, i, 5) ? "" : PQgetvalue(res, i, 5);
        profile.rssi_history_summary = PQgetisnull(res, i, 6) ? "" : PQgetvalue(res, i, 6);
        profile.is_approved = (PQgetvalue(res, i, 7)[0] == 't');
        profiles.push_back(profile);
    }

    PQclear(res);
    return profiles;
}

void DatabaseManager::upsert_wifi_profile(const WifiProfile& profile)
{
    if (!profile.bssid) {
        return;
    }

    ConnGuard guard(pool);
    const char* paramValues[7] = {
        profile.interface_name.c_str(),
        profile.ssid.c_str(),
        profile.bssid->c_str(),
        profile.security_mode.empty() ? nullptr : profile.security_mode.c_str(),
        profile.channel_history.empty() ? nullptr : profile.channel_history.c_str(),
        profile.rssi_history_summary.empty() ? nullptr : profile.rssi_history_summary.c_str(),
        profile.is_approved ? "true" : "false",
    };

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO wifi_profiles (interface_name, ssid, bssid, security_mode, channel_history, rssi_history_summary, is_approved) "
        "VALUES ($1, $2, $3::macaddr, $4, $5, $6, $7::boolean) "
        "ON CONFLICT (interface_name, ssid, bssid) DO UPDATE SET "
        "security_mode = COALESCE(EXCLUDED.security_mode, wifi_profiles.security_mode), "
        "channel_history = COALESCE(EXCLUDED.channel_history, wifi_profiles.channel_history), "
        "rssi_history_summary = COALESCE(EXCLUDED.rssi_history_summary, wifi_profiles.rssi_history_summary), "
        "is_approved = EXCLUDED.is_approved, updated_at = NOW();",
        7,
        nullptr,
        paramValues,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Upsert failed (wifi_profiles): " << PQerrorMessage(guard.conn) << std::endl;
    }
    PQclear(res);
}
