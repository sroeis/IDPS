#include <iostream>
#include "DatabaseManager.h"
#include "xdp/src/xdp_loader.h"

int main()
{
    DatabaseManager db("host=127.0.0.1 dbname=idpsdb user=idps password=idps123");

    if (!db.connect()) {
        std::cerr << "Database connection failed, exiting\n";
        return 1;
    }
    
    Load(db);

    
}