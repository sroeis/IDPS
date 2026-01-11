#include "DatabaseManager.h"
#include <iostream>

DatabaseManager::DatabaseManager(const std::string& conninfo)
    : conn(nullptr), conninfo(conninfo) {}

DatabaseManager::~DatabaseManager() {
    disconnect();
}

bool DatabaseManager::connect() {
    conn = PQconnectdb(conninfo.c_str());

    if (PQstatus(conn) != CONNECTION_OK) {
        std::cerr << "DB Connection failed: " << PQerrorMessage(conn);
        return false;
    }

    PGresult* res = PQexec(conn, "LISTEN blacklist_update");
    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        fprintf(stderr, "LISTEN failed: %s\n", PQerrorMessage(conn));
        PQclear(res);
        exit(1);
    }
    PQclear(res);

    return true;
}

void DatabaseManager::disconnect() {
    if (conn) PQfinish(conn);
    conn = nullptr;
}

std::vector<std::string> DatabaseManager::get_ips_to_block() {
    std::vector<std::string> result;

    // thats just wrong 
    const char* query = "SELECT * FROM blacklist WHERE entrytype = 'ip';";
    /*
    SELECT * FROM blacklist WHERE entrytype = 'ip';
    
    */
    PGresult* res = PQexec(conn, query);

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed: " << PQerrorMessage(conn);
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

    const char* query = "SELECT * FROM blacklist WHERE entrytype = 'mac';";
    PGresult* res = PQexec(conn, query);

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed: " << PQerrorMessage(conn);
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

    const char* query = "SELECT * FROM blacklist WHERE entrytype = 'port';";
    PGresult* res = PQexec(conn, query);

    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        std::cerr << "Query failed: " << PQerrorMessage(conn);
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
        conn,
        "INSERT INTO blacklist(entrytype, value) VALUES ($1, $2);",
        2,          // number of params
        nullptr,    // let postgres infer types
        paramValues,
        nullptr,    // param lengths (not needed for text)
        nullptr,    // param formats (text)
        0           // result format (text)
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Insert failed: " << PQerrorMessage(conn) << std::endl;
    }

    PQclear(res);

}

bool DatabaseManager::removeBlock(int type, const std::string &value)
{
    std::string Stype;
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
        conn,
        "DELETE FROM blacklist WHERE entrytype = $1 AND value = $2;",
        2,          // number of params
        nullptr,    // let postgres infer types
        paramValues,
        nullptr,    // param lengths (not needed for text)
        nullptr,    // param formats (text)
        0           // result format (text)
    );

    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        std::cerr << "Delete failed: " << PQerrorMessage(conn) << std::endl;
        PQclear(res);
        return false;
    }

    PQclear(res);
    return true;
}

