#include "DatabaseManager.h"
#include <iostream>

struct ConnGuard {
    ConnectionPool* pool;
    PGconn* conn;
    ConnGuard(std::unique_ptr<ConnectionPool>& p) : pool(p.get()) { conn = pool->acquire(); }
    ~ConnGuard() { pool->release(conn); }
};

DatabaseManager::DatabaseManager(const std::string& conninfo, size_t pool_size)
    :conninfo(conninfo), pool(std::make_unique<ConnectionPool>(conninfo, pool_size)) {}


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

    const char* query = "SELECT value FROM blacklist WHERE entrytype = 'ip';";
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, query);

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

    const char* query = "SELECT value FROM blacklist WHERE entrytype = 'mac';";
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, query);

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

    const char* query = "SELECT value FROM blacklist WHERE entrytype = 'port';";
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, query);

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

    const char* query = "SELECT email FROM profile WHERE id = 1;";
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, query);

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(EMAIL): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return result;
    }

    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        result = PQgetvalue(res, i, 0);
    }

    PQclear(res);
    return result;


}

void DatabaseManager::update_email_for_alerts(const std::string &new_email)
{

    const char* query =
        "INSERT INTO profile (id, email) VALUES (1, $1) "
        "ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email;";
    ConnGuard guard(pool);
    const char* paramValues[1];
    paramValues[0] = new_email.c_str();

    PGresult* res = PQexecParams(
        guard.conn,
        query,
        1,          // number of params
        nullptr,   // let postgres infer types
        paramValues,
        nullptr,   // param lengths
        nullptr,   // param formats (text)
        0           // result format
    );

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed(EMAIL Update): " << PQerrorMessage(guard.conn);
        PQclear(res);
        return;
    }

    PQclear(res);
    return;
}

void DatabaseManager::addDroppedPacket(const std::string& src_ip)
{
    // Store minimal dropped packet info for UI (timestamp is set by default NOW()).
    const char* query = "INSERT INTO dropped_packets (src_ip) VALUES ($1::inet);";
    ConnGuard guard(pool);

    const char* paramValues[1];
    paramValues[0] = src_ip.c_str();

    PGresult* res = PQexecParams(
        guard.conn,
        query,
        1,          // number of params
        nullptr,   // let postgres infer types
        paramValues,
        nullptr,   // param lengths (not needed for text)
        nullptr,   // param formats (text)
        0           // result format (text)
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Insert failed (dropped_packets): " << PQerrorMessage(guard.conn) << std::endl;
    }

    PQclear(res);
}

void DatabaseManager::addBlock(int type, const std::string &value)
{
    std::string Stype;
    ConnGuard guard(pool);
    switch (type)
    {
        case BLOCK_TYPE_IP:
            Stype = "ip";
            break;
        case BLOCK_TYPE_MAC:
            Stype = "mac";
            break;
        case BLOCK_TYPE_PORT:
            Stype = "port";
            break;
        default:
            std::cerr << "Invalid block type" << std::endl;
            return;
    }

    const char* paramValues[2];
    paramValues[0] = Stype.c_str();
    paramValues[1] = value.c_str();

    PGresult* res = PQexecParams(
        guard.conn,
        "INSERT INTO blacklist(entrytype, value) VALUES ($1, $2);",
        2,          // number of params
        nullptr,    // let postgres infer types
        paramValues,
        nullptr,    // param lengths (not needed for text)
        nullptr,    // param formats (text)
        0           // result format (text)
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Insert failed: " << PQerrorMessage(guard.conn) << std::endl;
    }

    PQclear(res);

}

bool DatabaseManager::removeBlock(int type, const std::string &value)
{
    std::string Stype;
    ConnGuard guard(pool);
    switch (type)
    {
        case BLOCK_TYPE_IP:
            Stype = "ip";
            break;
        case BLOCK_TYPE_MAC:
            Stype = "mac";
            break;
        case BLOCK_TYPE_PORT:
            Stype = "port";
            break;
        default:
            std::cerr << "Invalid block type" << std::endl;
            return false;
    }

    const char* paramValues[2];
    paramValues[0] = Stype.c_str();
    paramValues[1] = value.c_str();

    PGresult* res = PQexecParams(
        guard.conn,
        "DELETE FROM blacklist WHERE entrytype = $1 AND value = $2;",
        2,          // number of params
        nullptr,    // let postgres infer types
        paramValues,
        nullptr,    // param lengths (not needed for text)
        nullptr,    // param formats (text)
        0           // result format (text)
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Delete failed: " << PQerrorMessage(guard.conn) << std::endl;
        PQclear(res);
        return false;
    }

    PQclear(res);
    return true;
}

std::vector<DatabaseManager::Signature> DatabaseManager::get_signatures() {
    std::vector<Signature> result;
    
    const char* query = "SELECT id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds FROM signatures;";
    ConnGuard guard(pool);
    PGresult* res = PQexec(guard.conn, query);
    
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
        sig.protocol = PQgetvalue(res, i, 2) ? PQgetvalue(res, i, 2) : "";
        sig.is_enabled = (PQgetvalue(res, i, 3)[0] == 't');  // PostgreSQL returns 't' for true
        sig.action = PQgetvalue(res, i, 4) ? PQgetvalue(res, i, 4) : "ALERT";
        sig.threshold_count = std::stoi(PQgetvalue(res, i, 5));
        sig.threshold_window_seconds = std::stoi(PQgetvalue(res, i, 6));
        result.push_back(sig);
    }
    
    PQclear(res);
    return result;
}