#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PF_CONF="${PVPN_PF_CONF:-/etc/pf.conf}"
PF_BACKUP="${PVPN_PF_BACKUP:-/etc/pf.conf.pvpn.bak}"
ANCHOR_LINE='anchor "com.privatevpn.killswitch"'

restore_pf_conf() {
    if [[ -f "${PF_BACKUP}" ]]; then
        mv "${PF_BACKUP}" "${PF_CONF}"
        echo "Restored ${PF_CONF} from ${PF_BACKUP}"
    elif [[ -f "${PF_CONF}" ]]; then
        local tmp_file
        tmp_file="$(mktemp)"
        grep -Fv "${ANCHOR_LINE}" "${PF_CONF}" > "${tmp_file}" || true
        mv "${tmp_file}" "${PF_CONF}"
        echo "Removed ${ANCHOR_LINE} from ${PF_CONF}"
    fi
}

# Testable pf-only mode (used by T28 uninstall restore tests without requiring root)
if [[ "${PVPN_PF_ONLY:-0}" == "1" ]]; then
    restore_pf_conf
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: uninstall-daemon.sh must be run with sudo (as root)." >&2
    exit 1
fi

PLIST_DEST="/Library/LaunchDaemons/com.privatevpn.daemon.plist"
if [[ -f "${PLIST_DEST}" ]]; then
    launchctl bootout system "${PLIST_DEST}" 2>/dev/null || true
    rm -f "${PLIST_DEST}"
fi

# Flush kill switch anchor, release pf token, and restore original DNS
if [[ -f "${SCRIPT_DIR}/pvpn-recover.sh" ]]; then
    bash "${SCRIPT_DIR}/pvpn-recover.sh" || true
fi

restore_pf_conf
pfctl -f "${PF_CONF}" 2>/dev/null || true

rm -f /usr/local/libexec/pvpn-daemon
rm -rf /etc/pvpn /var/run/pvpn

echo "pvpn-daemon uninstalled cleanly and network settings restored."
