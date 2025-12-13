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
