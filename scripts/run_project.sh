#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND_DIR="${ROOT_DIR}/web/MainGUI"
FRONTEND_LOG="$(mktemp /tmp/idps-frontend.XXXXXX.log)"
FRONTEND_PID=""
SUDO_KEEPALIVE_PID=""
POSTGRES_CONTAINER=""
DOCKER_COMPOSE_CMD=()

cleanup() {
    if [[ -n "${FRONTEND_PID}" ]] && kill -0 "${FRONTEND_PID}" >/dev/null 2>&1; then
        kill "${FRONTEND_PID}" >/dev/null 2>&1 || true
        wait "${FRONTEND_PID}" 2>/dev/null || true
    fi

    if [[ -n "${SUDO_KEEPALIVE_PID}" ]] && kill -0 "${SUDO_KEEPALIVE_PID}" >/dev/null 2>&1; then
        kill "${SUDO_KEEPALIVE_PID}" >/dev/null 2>&1 || true
        wait "${SUDO_KEEPALIVE_PID}" 2>/dev/null || true
    fi
}

handle_signal() {
    trap - EXIT
    cleanup
    echo "run_project.sh interrupted."
    echo "Frontend log: ${FRONTEND_LOG}"
    exit 130
}

trap cleanup EXIT
trap handle_signal INT TERM

require_command() {
    local cmd="$1"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Missing required command: ${cmd}"
        exit 1
    fi
}

if [[ ! -f "${ROOT_DIR}/.env" ]]; then
    echo "Missing ${ROOT_DIR}/.env."
    echo "Create it first using the values documented in README.md."
    exit 1
fi

require_command docker
require_command npm
require_command make
require_command sudo

if docker compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
    DOCKER_COMPOSE_CMD=(docker-compose)
else
    echo "Could not find Docker Compose."
    exit 1
fi

POSTGRES_CONTAINER="$(awk -F= '$1=="POSTGRES_HOST" {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2}' "${ROOT_DIR}/.env")"
if [[ -z "${POSTGRES_CONTAINER}" ]]; then
    echo "Could not determine POSTGRES_HOST from ${ROOT_DIR}/.env."
    exit 1
fi

cd "${ROOT_DIR}"

if command -v systemctl >/dev/null 2>&1; then
    echo "Starting Docker service..."
    sudo systemctl start docker
fi

echo "Refreshing sudo credentials..."
sudo -v
( while true; do sudo -n true; sleep 60; done ) >/dev/null 2>&1 &
SUDO_KEEPALIVE_PID=$!

echo "Starting Docker services..."
sudo "${DOCKER_COMPOSE_CMD[@]}" --env-file .env up -d --build

echo "Waiting for PostgreSQL to become healthy..."
until [[ "$(sudo docker inspect --format '{{.State.Health.Status}}' "${POSTGRES_CONTAINER}" 2>/dev/null || true)" == "healthy" ]]; do
    sleep 2
done

echo "Starting frontend dev server..."
npm run dev --prefix "${FRONTEND_DIR}" >"${FRONTEND_LOG}" 2>&1 &
FRONTEND_PID=$!
sleep 3

if ! kill -0 "${FRONTEND_PID}" >/dev/null 2>&1; then
    echo "Frontend failed to start. Check ${FRONTEND_LOG}"
    exit 1
fi

echo "Building native detector..."
make

echo "Project is starting:"
echo "- Backend/API and database: Docker"
echo "- Frontend: http://localhost:5173/"
echo "- Frontend log: ${FRONTEND_LOG}"
echo "- Native detector: sudo ./idps"

sudo ./idps
