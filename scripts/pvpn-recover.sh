#!/usr/bin/env bash
set -euo pipefail

RUN_DIR="${PVPN_RUN_DIR:-/var/run/pvpn}"
PF_ANCHOR="com.privatevpn.killswitch"
PF_TOKEN_FILE="${RUN_DIR}/pf_token"
ORIGINAL_NET_FILE="${RUN_DIR}/original_net.json"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: pvpn-recover.sh must be run with sudo (as root)." >&2
    exit 1
fi

echo "Flushing pf anchor ${PF_ANCHOR}..."
pfctl -a "${PF_ANCHOR}" -F all 2>/dev/null || true

if [[ -f "${PF_TOKEN_FILE}" ]]; then
    TOKEN="$(tr -d '[:space:]' < "${PF_TOKEN_FILE}")"
    if [[ -n "${TOKEN}" ]]; then
        echo "Releasing pfctl reference token ${TOKEN}..."
        pfctl -X "${TOKEN}" 2>/dev/null || true
    fi
    rm -f "${PF_TOKEN_FILE}"
fi

# Stop any orphaned OpenVPN process spawned by pvpn-daemon
pkill -f "${RUN_DIR}/active.ovpn" 2>/dev/null || true
rm -f "${RUN_DIR}/active.ovpn" "${RUN_DIR}/auth.txt"

if [[ -f "${ORIGINAL_NET_FILE}" ]]; then
    echo "Restoring DNS from ${ORIGINAL_NET_FILE}..."
    python3 - "${ORIGINAL_NET_FILE}" <<'PY'
import json, subprocess, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
svc = data.get("service_name")
dns = data.get("dns_servers") or []
if svc:
    cmd = ["networksetup", "-setdnsservers", svc]
    if dns:
        cmd.extend(dns)
    else:
        cmd.append("Empty")
    subprocess.run(cmd, check=False)
PY
    rm -f "${ORIGINAL_NET_FILE}"
else
    echo "No ${ORIGINAL_NET_FILE} found; resetting Wi-Fi DNS to DHCP default (Empty)..."
    networksetup -setdnsservers "Wi-Fi" Empty 2>/dev/null || true
fi

echo "Emergency network recovery complete."
