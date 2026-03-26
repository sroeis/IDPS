![Dashboard](ScreenShot1.png)
# IDPS

IDPS is a Linux-based intrusion detection and prevention system designed to protect a network from threats and malicious actors. It uses eBPF/XDP at the kernel level to inspect traffic early and drop packets that match blocked rules, while allowing normal traffic to continue.

The main detection and prevention engine is written in C++. It connects to the eBPF/XDP layer, receives packet events, and passes them through the relevant detectors. The engine loads attack signatures from the database, and those signatures define detection parameters, response actions, and thresholds for different types of attacks.
Currently the supported detectors are:
* SYN flood DoS
* ARP spoofing
* IP spoofing
* DNS spoofing
* DHCP spoofing
* Traffic spike
* Evil Twin

When a detector identifies suspicious activity, the prevention layer applies the action defined by the matching signature. Depending on the configuration, this can trigger an alert email, block an IP address or MAC address, or log the finding to the database.

The project also includes a web dashboard built with React, connected to a Node.js backend that serves as an API for the PostgreSQL database. The backend and database run in separate Docker containers. Through the dashboard, users can monitor network activity, view alerts and detected attacks, inspect traffic statistics, manage signatures, and control parts of the IDPS configuration.

## Testing

To test the detection pipeline, the project also includes a Python-based attack harness in [Python/main.py](beer_sheva-102-idps/Python/main.py). It is intended to run from a second machine on the same network as the IDPS host and generates traffic for each supported detection scenario.

The supported test scenarios are:

* SYN flood DoS
* ARP spoofing
* IP spoofing
* DNS spoofing
* DHCP spoofing
* Traffic spike
* Evil Twin

The automated "run all" flow covers the packet-based tests. Evil Twin testing is handled separately because it requires setting up a rogue Wi-Fi access point.





# Project Setup

## How to Run

1. **Clone the repository**

```bash
git clone <repo-url>
cd <repo-folder>
```

2. **Install dependencies**

This project includes an installer script for Ubuntu/Debian systems:

```bash
./scripts/install_dependencies.sh
```

3. **Create the environment file**

Create a file called `.env` in the project root.

Edit `.env` with:

```env
SERVER_HOST=localhost
SERVER_PORT=3001
POSTGRES_HOST=idps_postgres
POSTGRES_PORT=5432
POSTGRES_USER=idps
POSTGRES_PASSWORD=idps123
POSTGRES_DB=idpsdb

FROM_MAIL=example@xyz.com
PASSWORD=your email access token
```

4. **Start the project**

This script starts Docker, runs the frontend, builds the native project with `make`, and launches `./idps` with `sudo`:

```bash
./scripts/run_project.sh
```

## Access

* Backend API: `http://localhost:3001/api`
* Frontend: `http://localhost:5173/`

## Useful Manual Commands

If you want to run something inside the database container:

```bash
docker exec -it idps_postgres psql -U idps idpsdb
```

After that you can execute SQL commands such as:

```sql
\dt
\d blacklist
```

Useful debugging commands:

```bash
# Open a UDP connection at port 9999
nc -u -l 9999

# Open the file where bpf_printk writes logs
sudo cat /sys/kernel/debug/tracing/trace_pipe

# Clean build artifacts
make clean
```

## Reset Database

If you need to fully reset the database:

```bash
docker compose down -v
./scripts/run_project.sh
```
