# Oracle Cloud Always Free US Anchor Setup Guide

This guide provisions a $0/month private WireGuard VPN anchor with internal-only AdGuard Home DNS blocking on Oracle Cloud Infrastructure (OCI).

## 1. Account Creation and Home Region

1. Create an Oracle Cloud Free Tier account.
2. Choose **US West (San Jose)** (`us-sanjose-1`) or **US West (Phoenix)** (`us-phoenix-1`) as your permanent home region.
   - Home region cannot be changed later.
   - US West gives lower round-trip latency from WIB (~170 to 190 ms) than US East.
3. Always Free includes **10 TB/month** outbound data transfer at $0.

## 2. Prevent 7-Day Idle Reclamation (Stay Strictly $0)

Oracle may reclaim idle Always Free Ampere A1 instances if CPU, network, and memory utilization remain below 20% for 7 days.

To avoid reclamation while keeping cost at $0:

1. **Option A (Recommended for A1.Flex):** Upgrade the OCI account to **Pay-As-You-Go (PAYG)** and stay strictly inside Always Free shapes and 10 TB/month transfer. PAYG accounts are not subject to idle reclamation.
   - Immediately create an OCI **Budget** alert at **$1.00/month** (actual and forecasted spend) under *Billing & Cost Management -> Budgets*.
2. **Option B:** Use the AMD Micro shape (`VM.Standard.E2.1.Micro`, 1 GB RAM), which fits WireGuard and AdGuard Home (OISD Small + AdGuard DNS filter) comfortably.

## 3. Launch Ubuntu 24.04 Instance

1. Go to *Compute -> Instances -> Create instance*.
2. **Image:** Canonical Ubuntu 24.04 LTS (Minimal or Standard).
3. **Shape:**
   - `VM.Standard.E2.1.Micro` (Always Free, 1 OCPU, 1 GB RAM, AMD), or
   - `VM.Standard.A1.Flex` (Always Free, 1 OCPU, 6 GB RAM, ARM).
4. **Networking:** Assign a public IPv4 address (reserve an ephemeral or reserved public IP).
5. **SSH Keys:** Upload your Mac's SSH public key (`~/.ssh/id_ed25519.pub`). Password login is disabled by `cloud-init.yaml`.
6. **Cloud-init Script:**
   - Expand *Show advanced options -> Management -> Initialization script*.
   - Paste the full contents of `infra/oracle-us/cloud-init.yaml`.
7. Click **Create**.

## 4. Configure OCI VCN Security List

Open *Networking -> Virtual Cloud Networks -> <your VCN> -> Subnets -> <public subnet> -> Security Lists -> Default Security List*.

Ensure **Ingress Rules** allow ONLY:

| Source CIDR | IP Protocol | Destination Port | Purpose |
| --- | --- | --- | --- |
| `0.0.0.0/0` (or your static IP) | TCP | `22` | SSH (key-only) |
| `0.0.0.0/0` | UDP | `443` | WireGuard (`wg0`) |

Do NOT open ports `53`, `3000`, or `51820` to the public internet.

## 5. Verify Provisioning

SSH into the new instance using its public IP:

```bash
ssh ubuntu@<ORACLE_PUBLIC_IP>
```

Wait for cloud-init to finish and verify all services and firewall bindings:

```bash
cloud-init status --wait
sudo wg show wg0
sudo ufw status verbose
sudo ss -tulnp | grep -E ':(53|3000|443)\b'
```

Expected state:
- `wg0` is up on UDP port `443` with peer `10.10.0.2/32`.
- `ufw` shows `22/tcp` and `443/udp` allowed publicly, and ports `53` and `3000` allowed only `on wg0` to `10.10.0.1`.
- `ss -tulnp` shows AdGuard Home listening strictly on `10.10.0.1:53` and `10.10.0.1:3000` (never `0.0.0.0`).

## 6. Copy Keys to the macOS App and Clean Up

1. Print the generated connection values:

```bash
sudo cat /root/pvpn-connection-info.txt
```

2. Open the Private VPN macOS app -> **Settings** -> **Oracle US Anchor**, and enter:
   - **Endpoint IP:** `<ORACLE_PUBLIC_IP>`
   - **Port:** `443`
   - **Server Public Key:** value from `Server Public Key`
   - **Client Private Key:** value from `Client Private Key` (saved directly into macOS Keychain, never written to disk by the app or daemon)
3. Once connected and verified, delete the client private key from the Oracle VM so only your Mac holds it:

```bash
sudo shred -u /etc/wireguard/client-mac.key /root/pvpn-connection-info.txt
```

## 7. Verify Tunnel and AdGuard Home (from macOS)

While connected to the **Private US Anchor**:

1. Confirm exit IP matches `<ORACLE_PUBLIC_IP>`:
   ```bash
   curl -4 https://ifconfig.me
   ```
2. Confirm DNS resolves through `10.10.0.1` and blocks ads:
   ```bash
   dig +short google.com @10.10.0.1
   dig +short doubleclick.net @10.10.0.1
   ```
   (`doubleclick.net` should return `0.0.0.0`.)
3. Open `http://10.10.0.1:3000` in your browser to view or tune AdGuard Home filters (reachable only while connected to `wg0`).
