# Project Setup

## Prerequisites

1. **Install Docker**

```bash
# For Ubuntu/Debian
sudo apt update
sudo apt install -y docker.io docker-compose
sudo systemctl enable --now docker
```

More info: [https://docs.docker.com/get-docker/](https://docs.docker.com/get-docker/)

2. **Install Node.js and npm**

```bash
sudo apt install -y nodejs npm
```

3. **Install libpq (PostgreSQL client library)**

```bash
sudo apt install -y libpq-dev
```

4. **Install curl**

```bash
sudo apt install libcurl4-gnutls-dev
```

5. **Install Visual Studio Code**

```bash
# Download and install from https://code.visualstudio.com/
# Then you can open project with:
code .
```

6. **Install make**

```bash
sudo apt install -y make
```

## How to Run

1. **Clone the repository**

```bash
git clone <repo-url>
cd <repo-folder>
```

2. **Create the environment file**

create a file called .env

Edit `.env` with:

```
SERVER_HOST=localhost
SERVER_PORT=3001
POSTGRES_HOST=idps_postgres
POSTGRES_PORT=5432
POSTGRES_USER=idps
POSTGRES_PASSWORD=idps123
POSTGRES_DB=idpsdb
```

3. **Build and start the project (first time or after Dockerfile/DB changes)**

```bash
docker compose --env-file .env up 
```

4. **Run normally (after first build)**

```bash
docker compose up --build



if you want to run something inside the database in docker do the following:
press 'd' to detach after running compose up 
after that enter this command:

docker exec -it idps_postgres psql -U idps idpsdb

after that you can execute commands
do \dt to see the tables
\d blacklist to see what that table looks like
or just run sql code.
```

5. **Run React Frontend**

```bash
cd web/MainGUI
npm install
npm run dev
```

6. **Using Make **

```bash
# Build project using Makefile
make

# Run project (executable ./idps)
./idps
# or as root if needed
sudo ./idps

#open a udp connection at port 9999
nc -u -l 9999

#opens the file where the bpf_printk prints to.
sudo cat /sys/kernel/debug/tracing/trace_pipe

# Clean build artifacts
make clean
```

## Access

* Backend API: `http://localhost:3001/api/blacklist`
* Frontend: `http://localhost:5173/`

## Reset database (if needed)

```bash
docker compose down -v
docker compose --env-file .env up --build
```
