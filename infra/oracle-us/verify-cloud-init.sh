#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLOUD_INIT="${1:-${SCRIPT_DIR}/cloud-init.yaml}"

PASS=0
FAIL=0

ok() {
  echo "[OK]   $1"
  PASS=$((PASS + 1))
}

fail() {
  echo "[FAIL] $1" >&2
  FAIL=$((FAIL + 1))
}

if [[ ! -f "${CLOUD_INIT}" ]]; then
  fail "cloud-init file not found: ${CLOUD_INIT}"
  echo "Summary: ${PASS} passed, ${FAIL} failed" >&2
  exit 1
fi
ok "cloud-init.yaml exists at ${CLOUD_INIT}"

# 1. Check #cloud-config header
if head -n 1 "${CLOUD_INIT}" | grep -q '^#cloud-config$'; then
  ok "Header starts with #cloud-config"
else
  fail "First line must be #cloud-config"
fi

# 2. Validate YAML syntax (Python PyYAML -> Ruby stdlib YAML -> Python structural fallback)
YAML_VALID=0
if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
  if python3 - "${CLOUD_INIT}" <<'PY'
import sys, yaml
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = yaml.safe_load(f)
assert isinstance(doc, dict), "Top-level YAML must be a mapping"
for key in ("packages", "write_files", "runcmd"):
    assert key in doc, f"Missing top-level key: {key}"
PY
  then
    ok "YAML syntax valid (verified via python3 PyYAML)"
    YAML_VALID=1
  else
    fail "YAML syntax invalid (python3 PyYAML)"
  fi
elif command -v ruby >/dev/null 2>&1; then
  if ruby -ryaml -e '
    doc = YAML.safe_load(File.read(ARGV[0]))
    raise "Top-level YAML must be a mapping" unless doc.is_a?(Hash)
    %w[packages write_files runcmd].each do |k|
      raise "Missing top-level key: #{k}" unless doc.key?(k)
    end
  ' "${CLOUD_INIT}"
  then
    ok "YAML syntax valid (verified via ruby stdlib YAML)"
    YAML_VALID=1
  else
    fail "YAML syntax invalid (ruby YAML)"
  fi
elif command -v python3 >/dev/null 2>&1; then
  if python3 - "${CLOUD_INIT}" <<'PY'
import sys, re
text = open(sys.argv[1], "r", encoding="utf-8").read()
assert "\t" not in text, "YAML must not contain raw tab characters"
for key in ("packages:", "write_files:", "runcmd:"):
    assert re.search(rf"^{key}\s*$", text, re.M), f"Missing top-level key: {key}"
PY
  then
    ok "YAML structural checks passed (python3 fallback without PyYAML)"
    YAML_VALID=1
  else
    fail "YAML structural checks failed"
  fi
else
  fail "No python3 or ruby interpreter available to validate YAML"
fi

# 3. WireGuard configuration invariants
if grep -Eq 'ListenPort[[:space:]]*=[[:space:]]*443\b' "${CLOUD_INIT}"; then
  ok "WireGuard ListenPort = 443 configured"
else
  fail "WireGuard ListenPort = 443 missing"
fi

if grep -Eq 'Address[[:space:]]*=[[:space:]]*10\.10\.0\.1/24\b' "${CLOUD_INIT}"; then
  ok "WireGuard subnet Address = 10.10.0.1/24 configured"
else
  fail "WireGuard subnet Address = 10.10.0.1/24 missing"
fi

if grep -Eq 'MASQUERADE' "${CLOUD_INIT}"; then
  ok "WireGuard NAT masquerade configured"
else
  fail "WireGuard NAT masquerade missing"
fi

if grep -Eq 'chmod[[:space:]]+(600|0600)[[:space:]]+/etc/wireguard' "${CLOUD_INIT}" || grep -Eq 'umask[[:space:]]+077' "${CLOUD_INIT}"; then
  ok "WireGuard key/config 0600 permissions enforced"
else
  fail "WireGuard key/config 0600 permissions missing"
fi

# 4. AdGuard Home pinned release + checksum + strict 10.10.0.1 bind (zero 0.0.0.0)
if grep -Eq 'sha256sum[[:space:]]+-c' "${CLOUD_INIT}"; then
  ok "AdGuard Home release tarball checksum verification present"
else
  fail "AdGuard Home checksum verification (sha256sum -c) missing"
fi

if grep -Eq 'address:[[:space:]]*"?10\.10\.0\.1:3000"?' "${CLOUD_INIT}" || grep -Eq 'bind_host:[[:space:]]*"?10\.10\.0\.1"?' "${CLOUD_INIT}"; then
  ok "AdGuard Home admin UI bound to 10.10.0.1:3000"
else
  fail "AdGuard Home admin UI bind to 10.10.0.1:3000 missing"
fi

if grep -Eq -- '-[[:space:]]*"?10\.10\.0\.1"?' "${CLOUD_INIT}" && grep -Eq 'port:[[:space:]]*53\b' "${CLOUD_INIT}"; then
  ok "AdGuard Home DNS bound to 10.10.0.1:53"
else
  fail "AdGuard Home DNS bind to 10.10.0.1:53 missing"
fi

# Verify zero 0.0.0.0 binds anywhere in cloud-init (especially AdGuard Home)
if grep -Eq '(bind_host|bind_hosts|address)[[:space:]]*:.*0\.0\.0\.0|-[[:space:]]*"?0\.0\.0\.0("|:|[[:space:]]|$)' "${CLOUD_INIT}"; then
  fail "Found forbidden 0.0.0.0 bind in cloud-init.yaml"
else
  ok "Zero 0.0.0.0 binds found"
fi

if grep -q 'https://dns.cloudflare.com/dns-query' "${CLOUD_INIT}" && grep -q 'https://dns.quad9.net/dns-query' "${CLOUD_INIT}"; then
  ok "AdGuard Home DoH upstreams (Cloudflare + Quad9) configured"
else
  fail "AdGuard Home DoH upstreams (Cloudflare + Quad9) missing"
fi

if grep -Eiq 'oisd|adguard.*filter|adguardteam' "${CLOUD_INIT}"; then
  ok "AdGuard Home filter lists (OISD/AdGuard) configured"
else
  fail "AdGuard Home filter lists missing"
fi

# 5. UFW firewall invariants
if grep -Eq 'ufw[[:space:]]+default[[:space:]]+deny[[:space:]]+incoming' "${CLOUD_INIT}"; then
  ok "ufw default deny incoming configured"
else
  fail "ufw default deny incoming missing"
fi

if grep -Eq 'ufw[[:space:]]+allow[[:space:]]+22/tcp' "${CLOUD_INIT}" && grep -Eq 'ufw[[:space:]]+allow[[:space:]]+443/udp' "${CLOUD_INIT}"; then
  ok "ufw allows public 22/tcp and 443/udp"
else
  fail "ufw public allow rules for 22/tcp and 443/udp missing"
fi

if grep -Eq 'ufw[[:space:]]+allow[[:space:]]+in[[:space:]]+on[[:space:]]+wg0[[:space:]]+to[[:space:]]+10\.10\.0\.1[[:space:]]+port[[:space:]]+53\b' "${CLOUD_INIT}"; then
  ok "ufw allows port 53 strictly in on wg0 to 10.10.0.1"
else
  fail "ufw rule allowing port 53 in on wg0 to 10.10.0.1 missing"
fi

if grep -Eq 'ufw[[:space:]]+allow[[:space:]]+in[[:space:]]+on[[:space:]]+wg0[[:space:]]+to[[:space:]]+10\.10\.0\.1[[:space:]]+port[[:space:]]+3000\b' "${CLOUD_INIT}"; then
  ok "ufw allows port 3000 strictly in on wg0 to 10.10.0.1"
else
  fail "ufw rule allowing port 3000 in on wg0 to 10.10.0.1 missing"
fi

# Ensure no public ufw allow for 53 or 3000 (i.e. without "in on wg0")
if grep -E 'ufw[[:space:]]+allow[[:space:]]' "${CLOUD_INIT}" | grep -Ev 'in[[:space:]]+on[[:space:]]+wg0' | grep -Eq '\b(53|3000)\b'; then
  fail "Found public ufw allow rule for port 53 or 3000"
else
  ok "No public ufw allow rules for port 53 or 3000"
fi

# 6. Sysctl IPv4 forwarding and SSH hardening
if grep -Eq 'net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1' "${CLOUD_INIT}"; then
  ok "net.ipv4.ip_forward=1 enabled"
else
  fail "net.ipv4.ip_forward=1 missing"
fi

if grep -Eq 'PasswordAuthentication[[:space:]]+no' "${CLOUD_INIT}"; then
  ok "SSH PasswordAuthentication no configured"
else
  fail "SSH PasswordAuthentication no missing"
fi

# 7. systemd-resolved stub listener conflict disabled
if grep -Eq 'DNSStubListener[[:space:]]*=[[:space:]]*no' "${CLOUD_INIT}"; then
  ok "systemd-resolved DNSStubListener=no configured"
else
  fail "systemd-resolved DNSStubListener=no missing"
fi

echo "Summary: ${PASS} passed, ${FAIL} failed"
if [[ "${FAIL}" -gt 0 || "${YAML_VALID}" -ne 1 ]]; then
  exit 1
fi
exit 0
