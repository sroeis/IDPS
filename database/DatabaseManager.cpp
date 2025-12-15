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

    return true;
}

void DatabaseManager::disconnect() {
    if (conn) PQfinish(conn);
    conn = nullptr;
}

std::vector<std::string> DatabaseManager::get_ips_to_block() {
    std::vector<std::string> result;

    const char* query = "SELECT ip FROM blocked_ips;";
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

    const char* query = "SELECT mac FROM blocked_macs;";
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
    return result;}

std::vector<uint16_t> DatabaseManager::get_ports_to_block()
{
    std::vector<uint16_t> result;

    const char* query = "SELECT port FROM blocked_ports;";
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
    return result;}
