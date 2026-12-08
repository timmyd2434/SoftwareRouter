# SoftRouter - Web-Based Software Router

A modern, high-performance web-based router management interface built with **React** (frontend) and **Go** (backend). Designed to turn any Debian or Ubuntu server into a powerful, security-hardened network appliance.

## Key Features

### Integrated Security Stack
- **IDS/IPS (Suricata)**: Real-time network intrusion detection and prevention.
- **Threat Intelligence (CrowdSec)**: Community-driven IP reputation and automated blocking.
- **Firewall (NFTables)**: Full GUI for managing kernel-level network filtering with human-readable parsing.
- **Access Control**: Zero Trust architecture with strict localhost binding and WAN/LAN zone management.
- **Ad-Blocking**: Native support and management for **AdGuard Home** and **Pi-hole**.

### Network & Interfaces
- **VLANs, Bridges & Link Bonding**: Create and manage 802.1Q VLANs, Linux bridges, and LACP/active-backup bonds with reboot persistence.
- **Routing & Multi-WAN**: Static routes, dynamic routing (BGP/OSPF via FRR), and Multi-WAN failover/load-balancing.
- **Traffic Control (QoS) & IPv6 RA**: Bandwidth shaping/SQM and IPv6 SLAAC (`radvd`) configuration.
- **Smart Labeling & Guest/IoT Isolation**: Organize ports as WAN, LAN, DMZ, Guest, IoT, or Trunk, with automatic default-drop isolation and per-network exceptions.
- **Device Access**: Cross-VLAN mDNS/SSDP discovery and scoped firewall rules for Roku (ECP, Private Listening, WoL) and Google Cast/Home devices.
- **Live Monitoring**: Real-time traffic stats, per-device bandwidth, active connection tracking, and Wake-on-LAN.

### VPN, Security & Access Control
- **WireGuard & OpenVPN**: Built-in WireGuard server + client management (QR codes, auto-allocated IPs) and OpenVPN server/client with Policy-Based Routing (PBR).
- **GeoBlocking, Parental Controls & Scheduling**: Country IP-list blocking, device schedules, and time-based firewall rules.
- **Privilege Separation**: Root-only `softrouter-privhelper` Unix socket daemon with strict argument/path policies and non-root cutover support ([docs/NONROOT_CUTOVER.md](./docs/NONROOT_CUTOVER.md)).
- **Hardened Sessions & Backups**: HttpOnly session cookies, CSRF protection, per-IP rate limiting, Argon2id-encrypted backups, and daily-rotated JSON audit logs.

### Documentation
All guides live in [`./docs/`](./docs/README.md):
- [Security & Hardening](./docs/SECURITY.md) | [Hardening Notes](./docs/HARDENING.md) | [Non-Root Cutover](./docs/NONROOT_CUTOVER.md)
- [Guest / IoT Networks](./docs/GUEST_NETWORK.md) | [Device Access](./docs/DEVICE_ACCESS.md)
- [HTTPS / TLS Setup](./docs/HTTPS_SETUP.md) | [Fail2Ban Setup](./docs/FAIL2BAN_SETUP.md)
- [FAQ](./docs/FAQ.md) | [Troubleshooting](./docs/TROUBLESHOOTING.md) | [Update Guide](./docs/README_UPDATE.md)

### System Management
- **Service Governance**: Unified dashboard to Start/Stop/Restart critical services (dnsmasq, WireGuard, OpenVPN, etc.).
- **Credential Security**: SHA-256 password hashing and secure token-based session management.
- **Appliance Deployment**: Single-script installation that converts a fresh OS into a router in minutes.

### Phase 2 Security Features
- **Audit Logging**: Comprehensive audit trail for all security-sensitive operations
  - JSON line format with automatic daily rotation
  - Filter by date, action, user via web UI
  - Tracks: firewall changes, credential updates, settings, backups, sessions
- **Backup & Restore**: Full system configuration snapshots
  - One-click backup creation and download
  - Upload and restore with automatic pre-restore backup
  - Includes: configs, credentials, metadata, DHCP, port forwarding
- **API Rate Limiting**: Brute force attack prevention
  - Token bucket algorithm with per-IP tracking
  - Login: 10 req/min (configurable for other endpoints)
  - Standard rate limit headers (X-RateLimit-*)
- **Session Management**: Track and control active sessions
  - View all active sessions (IP, device, timestamps)
  - Manual session revocation capability
  - 24-hour timeout with auto-renewal
- **Error Sanitization**: Prevent information leakage
  - Error code system for debugging
  - Separate user-facing vs internal error messages
  - Structured logging with error codes

### Access Control & Security
- **Secure Binding**: WebUI binds strictly to localhost (`127.0.0.1`), preventing accidental exposure.
- **Zone-Based Firewall**:
  - **LAN**: Trusted access via secure DNAT proxies.
  - **WAN**: Blocked by default. Optionally enable access via custom, obscure ports (e.g., 980/9443).
- **Port Forwarding**: Robust implementation with Hairpin NAT support, integrated directly into the NFTables pipeline.

### Resilience & High Availability
- **Interface Persistence**: Dynamic configurations of VLANs, Bridges, Bonds, and IP allocations automatically persist across system reboots.
- **Local Restore**: Directly trigger restorations from backups stored on the local router disk via the settings dashboard.
- **Resilient DHCP**: Automated systemd restart configurations for the DHCP server (dnsmasq) to ensure network recovery.
- **Diagnostics Integration**: Built-in support for `traceroute` and `speedtest-cli` network diagnostics tools.

---

## Installation & Deployment

### Master Installation (Recommended)
SoftRouter is optimized for headless servers. Run the comprehensive installer to set up the entire stack:

```bash
git clone -b Dev https://github.com/timmyd2434/SoftwareRouter.git
cd SoftwareRouter
sudo ./install.sh
```

**What the installer handles:**
1.  **Core Toolchain**: Installs Go, Node.js, NFTables, and network utilities.
2.  **Security Setup**: configures your admin account and API secrets.
3.  **IDS/IPS Integration**: Optional one-click setup for Suricata & CrowdSec.
4.  **DNS Optimization**: Automatically resolves Port 53 conflicts (disables `systemd-resolved` stub).
5.  **AdGuard Home**: Optional DNS ad-blocking with web UI (Port 3000).
6.  **UniFi Controller**: Optional network management for UniFi devices (requires AVX CPU).
7.  **Production Build**: Compiles the Go binary and builds the optimized React frontend.
8.  **Persistence**: Installs a `softrouter.service` for automated startup on boot.

**Tested on:**
- Debian 12 (Bookworm) stable
- Debian 13 (Trixie) — current stable release (primary target)
- Ubuntu 22.04 LTS and 24.04 LTS

### Accessing the Interface
- **URL**: `http://<YOUR_ROUTER_IP>`
- **Admin Port**: 80
- **Default Credentials**: Set during installation (Step 2/10).

### Post-Installation Configuration
After installation, access the **Settings** page to configure:
- **AdGuard Home Integration**: Enter URL and credentials to enable real-time DNS analytics
- **Cloudflare Tunnel**: Configure Zero Trust access
- **Administrative Credentials**: Update username and password
- **Backup & Restore**: Create system backups or restore from previous snapshots
- **Session Management**: View and manage active sessions
- **Access Control**: Configure WAN access rules and interface zones (LAN/WAN)

Access the **Audit Logs** page to:
- View complete audit trail of all security operations
- Filter logs by date range, action type, or user
- Monitor system changes and administrative actions

---

## Tips & Config

### AdGuard Home DNS Analytics
The DNS Analytics page integrates with AdGuard Home to display:
- Real-time DNS queries and blocked domains
- Top queried and blocked domains
- Ad-blocking statistics

**Setup via Settings UI:**
1. Navigate to **Settings** → **AdGuard Home Integration**
2. Enter AdGuard URL (e.g., `http://localhost:3000`)
3. Enter username and password
4. Click Save

No service restart required - changes take effect immediately!

### Reclaiming Port 53
If you install **AdGuard Home** or **Pi-hole**, you must free up port 53 which Ubuntu occupies by default. The `install.sh` script handles this automatically (when you answer "y" to freeing port 53), but you can do it manually:
```bash
# Disable Ubuntu's internal listener
echo -e "[Resolve]\nDNSStubListener=no" | sudo tee /etc/systemd/resolved.conf.d/softrouter.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

### Managing Security
Verify your security stance via CLI:
```bash
# View CrowdSec active bans
sudo cscli decisions list

# Check Suricata logs
tail -f /var/log/suricata/eve.json | jq
```

### Using Phase 2 Features
Access security features via the web UI or API:

**Audit Logs:**
```bash
# View audit logs via API
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost/api/audit/logs?limit=50"

# Filter by action
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost/api/audit/logs?action=firewall.add"
```

**Backup & Restore:**
```bash
# Create backup
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost/api/backup/create > backup.json

# List backups
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost/api/backup/list
```

**Session Management:**
```bash
# List active sessions
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost/api/sessions
```

---

## Project Structure
- `backend/`: Go API server (Port 80). Handles kernel interactions (IP, NFT, systemd).
- `frontend/`: React + Vite SPA. Modern, glassmorphism-based UI.
- `install.sh`: All-in-one installation script for full appliance deployment.
- `/etc/softrouter/`: Secure persistent storage for credentials and configuration.

## Development
To run in development mode with live-reloading:
1.  **Backend**: `cd backend && sudo go run main.go`
2.  **Frontend**: `cd frontend && npm install && npm run dev -- --host`

---

Built with design of secure, open-source networking with a simplistic WebUI instead of command line programming. 
