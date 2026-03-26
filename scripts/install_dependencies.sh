#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -eq 0 ]]; then
    echo "Run this script as your normal user, not as root."
    exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
    echo "This installer currently supports Ubuntu/Debian systems with apt-get."
    exit 1
fi

pick_first_available_package() {
    local pkg
    for pkg in "$@"; do
        if apt-cache show "$pkg" >/dev/null 2>&1; then
            printf '%s\n' "$pkg"
            return 0
        fi
    done

    return 1
}

install_node_deps() {
    local dir="$1"

    if [[ -f "$dir/package-lock.json" ]]; then
        npm ci --prefix "$dir"
    else
        npm install --prefix "$dir"
    fi
}

echo "Refreshing apt package metadata..."
sudo apt-get update

docker_compose_pkg="$(pick_first_available_package docker-compose-plugin docker-compose-v2 docker-compose || true)"
if [[ -z "${docker_compose_pkg}" ]]; then
    echo "Could not find a Docker Compose package in apt."
    exit 1
fi

APT_PACKAGES=(
    docker.io
    "${docker_compose_pkg}"
    nodejs
    npm
    libpq-dev
    libcurl4-gnutls-dev
    make
    clang
    llvm
    libbpf-dev
    libelf-dev
    build-essential
    pkg-config
)

echo "Installing system dependencies..."
sudo apt-get install -y "${APT_PACKAGES[@]}"

if command -v systemctl >/dev/null 2>&1; then
    echo "Enabling and starting Docker..."
    sudo systemctl enable --now docker
fi

echo "Installing backend npm dependencies..."
install_node_deps "${ROOT_DIR}/backend"

echo "Installing frontend npm dependencies..."
install_node_deps "${ROOT_DIR}/web/MainGUI"

cat <<EOF
Installation complete.

Next steps:
1. Create ${ROOT_DIR}/.env if you have not already.
2. Run ${ROOT_DIR}/scripts/run_project.sh to start the stack.
EOF
