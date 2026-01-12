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


void DatabaseManager::listen(std::function<void(std::string)> callback)
{
    
    ConnGuard guard(pool);
    std::cout << "Listening for notifications on DB..." << std::endl;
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
        std::cout << "Waiting for notification..." << std::endl;
        fd_set input_mask;
        FD_ZERO(&input_mask);
        FD_SET(sock, &input_mask);

        select(sock + 1, &input_mask, nullptr, nullptr, nullptr);
        PQconsumeInput(guard.conn);

        PGnotify* notify;
        while ((notify = PQnotifies(guard.conn)) != nullptr) {
            // const char*
            std::cout << "Received notification: " << notify->extra << std::endl;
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

