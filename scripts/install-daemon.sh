#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PF_CONF="${PVPN_PF_CONF:-/etc/pf.conf}"
PF_BACKUP="${PVPN_PF_BACKUP:-/etc/pf.conf.pvpn.bak}"
ANCHOR_LINE='anchor "com.privatevpn.killswitch"'

inject_pf_anchor() {
    if [[ ! -f "${PF_CONF}" ]]; then
        echo "Error: pf config not found at ${PF_CONF}" >&2
        exit 1
    fi

    if [[ ! -f "${PF_BACKUP}" ]]; then
        cp -p "${PF_CONF}" "${PF_BACKUP}"
        echo "Backed up ${PF_CONF} to ${PF_BACKUP}"
    fi

    if ! grep -Fq "${ANCHOR_LINE}" "${PF_CONF}"; then
        printf '\n%s\n' "${ANCHOR_LINE}" >> "${PF_CONF}"
        echo "Added ${ANCHOR_LINE} to ${PF_CONF}"
    else
        echo "${ANCHOR_LINE} already present in ${PF_CONF} (idempotent skip)"
    fi
}

# Testable pf-only mode (used by T28 idempotency tests without requiring root)
if [[ "${PVPN_PF_ONLY:-0}" == "1" ]]; then
    inject_pf_anchor
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: install-daemon.sh must be run with sudo (as root)." >&2
    exit 1
fi

# Verify Homebrew openvpn is installed
if [[ -x "/opt/homebrew/sbin/openvpn" ]]; then
    OVPN_BIN="/opt/homebrew/sbin/openvpn"
elif [[ -x "/usr/local/sbin/openvpn" ]]; then
    OVPN_BIN="/usr/local/sbin/openvpn"
else
    echo "Error: Homebrew openvpn not found. Install it first with: brew install openvpn" >&2
    exit 1
fi
echo "Found OpenVPN binary: ${OVPN_BIN}"

# Locate or build pvpn-daemon binary
SRC_BIN="${REPO_ROOT}/target/release/pvpn-daemon"
if [[ ! -x "${SRC_BIN}" ]]; then
    if [[ -n "${SUDO_USER:-}" ]]; then
        echo "Building pvpn-daemon release binary as ${SUDO_USER}..."
        su - "${SUDO_USER}" -c "cd '${REPO_ROOT}' && cargo build --release -p pvpn-daemon"
    else
        echo "Building pvpn-daemon release binary..."
        (cd "${REPO_ROOT}" && cargo build --release -p pvpn-daemon)
    fi
fi

INSTALL_BIN="/usr/local/libexec/pvpn-daemon"
mkdir -p /usr/local/libexec /etc/pvpn /var/run/pvpn
install -m 0755 -o root -g wheel "${SRC_BIN}" "${INSTALL_BIN}"

# Record installing user UID for getpeereid() IPC verification
if [[ -n "${SUDO_USER:-}" ]]; then
    OWNER_UID="$(id -u "${SUDO_USER}")"
else
    OWNER_UID="${EUID}"
fi
printf '%s\n' "${OWNER_UID}" > /etc/pvpn/owner_uid
chmod 0644 /etc/pvpn/owner_uid
chown root:wheel /etc/pvpn/owner_uid

chown root:staff /var/run/pvpn
chmod 0750 /var/run/pvpn

# Idempotently register pf kill switch anchor and reload pf.conf
inject_pf_anchor
pfctl -f "${PF_CONF}" || true

# Install and load LaunchDaemon
PLIST_DEST="/Library/LaunchDaemons/com.privatevpn.daemon.plist"
sed "s|__DAEMON_BIN__|${INSTALL_BIN}|g" "${SCRIPT_DIR}/com.privatevpn.daemon.plist.tmpl" > "${PLIST_DEST}"
chown root:wheel "${PLIST_DEST}"
chmod 0644 "${PLIST_DEST}"

launchctl bootout system "${PLIST_DEST}" 2>/dev/null || true
launchctl bootstrap system "${PLIST_DEST}"

echo "pvpn-daemon installed and started successfully (authorized UID: ${OWNER_UID})."
