#include <iostream>
#include "DatabaseManager.h"
#include "xdp/src/xdp_loader.h"
#include "alerts/AlertManager.h"

int main()
{

    //SendAlert("roeis239@gmail.com", "System started successfully.");
    
    
    DatabaseManager db("host=127.0.0.1 dbname=idpsdb user=idps password=idps123", 3);

    if (!db.is_healthy()) {
        std::cerr << "Database unreachable, exiting\n";
        return 1;
    }
    
    XdpLoader xdpLoader(db);
    xdpLoader.load();


    
    
}