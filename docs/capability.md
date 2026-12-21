# SoftRouter Capabilities

A comprehensive overview of SoftRouter's web UI, networking, security, monitoring, and system features.

---

## 1. Web UI, Navigation & Appearance

- **Sidebar Navigation (`Sidebar.jsx`, `MainLayout.jsx`)**
  - Collapsible category groups (`Overview`, `Networking`, `Security & Access`, `VPN & Remote`, `System & Logs`) that stay collapsed unless active or manually opened, with smooth expand/collapse animations and an active-category dot indicator.
  - Collapsible desktop icon-only rail (`68px` compact mode vs. `270px` full mode, persisted in `localStorage`) and responsive mobile drawer.
  - Quick-jump page search bar (`Cmd+K` / `Ctrl+K`) that auto-expands matching categories.
  - Customizable **UniFi Controller** external shortcut (configured in Settings, falling back to `https://<host>:8443`).
- **Themes & Skins (`index.css`, `Settings.jsx`, `ConfirmModal.css`, `AuditLogs.css`)**
  - 8 built-in CSS-variable-driven themes (`--bg-app`, `--bg-panel`, `--bg-card`, `--primary`, `--primary-hover`, `--text-main`, `--text-muted`):
    - **Default (Dark Slate / Indigo)**
    - **Cyber Emerald** (`emerald`)
    - **Nordic Frost** (`nord`)
    - **Clean Daylight** (`light`)
    - **Starry Night** (`starry-night`)
    - **Forest** (`forest`)
    - **Charcoal Amber** (`amber-dark`)
    - **Velvet Rose** (`velvet-rose`)
- **First-Boot Setup Wizard (`SetupWizard.jsx`)**: Guided initial configuration when the router needs first-boot setup (`/api/system/needs-setup`).

---

## 2. Traffic Monitoring & Analytics

- **Dashboard Traffic Overview (`Dashboard.jsx`)**
  - Real-time RX/TX throughput visualization using a Recharts `AreaChart` (`trafficHistory`) alongside system health, CPU/memory/uptime status, and top-level alerts.
- **Interface Traffic Stats (`TrafficStats.jsx`, `traffic_stats.go`)**
  - Per-interface historical RX/TX `AreaChart` (`/api/traffic/history?interface=...`) with interface selector and legend.
  - Live active connection tracking (`/api/traffic/connections`).
- **Per-Device Bandwidth (`DeviceTraffic.jsx`, `device_traffic.go`)**
  - Real-time download/upload rates (`rx_rate`, `tx_rate` in bps/Mbps) and daily cumulative usage per LAN device (`/api/traffic/devices`, `/api/traffic/device`) using `nf_conntrack` byte accounting.
  - Sortable table by current download/upload rate, totals, IP, or device name, plus per-device detail drill-down.
- **DNS Analytics (`DNSAnalytics.jsx`, `dns_handlers.go`)**
  - Integration with **AdGuard Home** and **Pi-hole** (`/api/dns/stats`) to display query volume, blocked percentage, top domains, and DNS privacy (DoT/DoH via Unbound) status.
- **Prometheus & Metrics Summary (`metrics.go`)**: `/metrics` (Prometheus exposition format) and `/api/metrics/summary`.

---

## 3. Networking & Routing

- **Interfaces, Bridges & VLANs (`Interfaces.jsx`, `interface_handlers.go`, `bridge_handlers.go`)**
  - View and manage physical interfaces, bring links up/down, configure static/DHCP IPv4 and IPv6 addresses, create/delete 802.1Q VLANs, create/manage Linux bridges and bridge members, and assign custom interface labels/metadata.
- **Link Bonding (`Bonding.jsx`, `bond_handlers.go`, `bond_options.go`)**
  - Create/delete bonded interfaces (LACP 802.3ad, active-backup, balance-rr, etc.) and manage bond member interfaces.
- **Static & Dynamic Routing (`Routing.jsx`, `DynamicRouting.jsx`, `routes.go`, `dynamic_routing.go`)**
  - Add/delete static routes (`/api/routes`) and configure dynamic routing protocols (`/api/routing/dynamic`).
- **Multi-WAN (`MultiWAN.jsx`, `wan_manager.go`)**
  - Configure multiple WAN interfaces, failover/load-balancing weights, and health checks (`/api/wan`).
- **Traffic Control / QoS (`TrafficControl.jsx`, `Traffic.jsx`, `qos_utils.go`)**
  - Configure traffic shaping, bandwidth limits, and QoS policies per interface (`/api/qos`).
- **DHCP & IPv6 Router Advertisements (`Clients.jsx`, `dhcp_utils.go`, `ra_handlers.go`, `radvd_config.go`)**
  - Configure per-interface DHCP pools, view active DHCP leases, create/remove static DHCP reservations, edit custom device names/types, and configure IPv6 Router Advertisements (`radvd`).
- **Network Resilience Checkpoints (`MainLayout.jsx`, `network_resilience.go`)**
  - Automatic rollback timer for risky network/firewall changes (`/api/network/checkpoint`, `/api/network/confirm`, `/api/network/rollback`) to prevent lockouts.

---

## 4. Security, Firewall & Access Control

- **Firewall & Aliases (`Firewall.jsx`, `firewall_handlers.go`, `firewall_manager.go`, `firewall_aliases.go`)**
  - `nftables`-backed firewall management: enable/disable firewall, add/delete rules, confirm changes with rollback protection, clean up stale rules, and manage reusable IP/port aliases (`/api/firewall/aliases`).
- **Port Forwarding & UPnP (`PortForwarding.jsx`, `port_forwarding_handlers.go`, `upnp.go`)**
  - Create, edit, and delete DNAT/port-forwarding rules (`/api/port-forwarding`) and manage UPnP/NAT-PMP settings (`/api/upnp/config`).
- **GeoBlocking (`GeoBlocking.jsx`, `geoblocking.go`, `geoblock_handlers.go`)**
  - Country-based IP blocklists using downloadable country IP sets (`/api/geoblocking/config`, `/api/geoblocking/download`).
- **IDS / IPS & App Control (`Security.jsx`, `suricata_manager.go`, `security_handlers.go`)**
  - **Suricata** IPS toggle and application-category blocking (`/api/suricata/ips`, `/api/suricata/app-control`), Suricata alert feed (`/api/security/suricata/alerts`), and **CrowdSec** active decisions/bans (`/api/security/crowdsec/decisions`).
- **Device Access Control (`DeviceAccess.jsx`, `device_access.go`, `device_access_learn.go`, `device_access_presets.go`)**
  - Per-device network isolation and preset rules (e.g., Google Cast/Roku discovery across VLANs), traffic-learning mode (`/api/device-access/learn`), and Wake-on-LAN integration.
- **Guest / IoT Network (`GuestAccess.jsx`, `guest_access_handlers.go`, `guest_network.go`, `guest_dns.go`)**
  - Isolated guest/IoT subnet rules, guest DNS controls, and per-rule access policies (`/api/guest-access`).
- **Parental Controls (`ParentalControls.jsx`, `parental_controls.go`)**
  - Device-level internet access schedules and content/category restrictions (`/api/parental/config`).

---

## 5. VPN & Remote Access

- **WireGuard Server & Peers (`RemoteAccess.jsx`, `vpn_handlers.go`, `wireguard_peers.go`)**
  - Add/delete WireGuard client peers, generate QR codes and downloadable `.conf` files (`/api/vpn/clients`, `/api/vpn/download`), and configure endpoint/port/protocol.
- **OpenVPN Server (`RemoteAccess.jsx`, `openvpn_server_utils.go`)**
  - Initialize OpenVPN server, create/revoke OpenVPN clients, and download `.ovpn` profiles (`/api/vpn/server-openvpn/*`).
- **VPN Client & Policy Routing (`RemoteAccess.jsx`, `vpn_client_utils.go`)**
  - Upload/sanitize OpenVPN client configs, start/stop VPN client connections, and route specific LAN IPs/subnets through the VPN tunnel (`/api/vpn/client/policies`).
- **Wake-on-LAN (`WakeOnLAN.jsx`, `wol.go`, `wol_handlers.go`)**
  - Save MAC/device targets and send magic packets (`/api/wol/wake`, `/api/wol/devices`).
- **Dynamic DNS & Cloudflare Tunnel (`Settings.jsx`, `ddns.go`)**
  - Cloudflare DDNS sync/verification (`/api/ddns/*`) and Cloudflare Tunnel (Argo) token configuration.

---

## 6. System Management, Diagnostics & Hardening

- **Services & Scheduling (`Services.jsx`, `Scheduling.jsx`, `system_handlers.go`, `schedule_engine.go`)**
  - Start/stop/restart system services (`dnsmasq`, `unbound`, `adguard`, `pihole-FTL`, `suricata`, `crowdsec`, `unifi`, etc.) and create recurring scheduled tasks (`/api/schedules`).
- **Diagnostics (`Diagnostics.jsx`, `diagnostics.go`, `speedtest.go`)**
  - Live `ping`, `traceroute`, `tcpdump` packet capture, `speedtest` with history, and live-streamed system logs (`/api/system/logs/stream`).
- **Notifications (`Notifications.jsx`, `notifications.go`)**
  - Configurable webhook/alert notifications with test delivery (`/api/notifications/*`).
- **Audit Logs (`AuditLogs.jsx`, `audit_log.go`)**
  - Filterable security audit trail with timestamp, user, action, resource, parsed details/errors, client IP, and success/failure status (`/api/audit/logs`).
- **Backup & Restore (`Settings.jsx`, `backup.go`)**
  - Encrypted configuration backups, local backup listing/deletion, and upload/local restore (`/api/backup/*`).
- **In-App Updates (`Settings.jsx`, `update_handlers.go`, `update_check.go`, `update.sh`)**
  - Check for git/branch updates and trigger full rebuild/redeploy from the WebUI (`/api/system/update/*`).
- **Security & Privilege Architecture (`main.go`, `auth_handlers.go`, `session.go`, `privhelper.go`, `rate_limit.go`)**
  - `HttpOnly`, `Secure`, `SameSite=Strict` cookie sessions with active session management/revocation (`/api/sessions`), single-use CSRF tokens, per-IP rate limiting, Host header allowlist (`allowed_hosts`), strict CSP/HSTS headers, `no-cache` on `index.html` for instant UI updates, and a split root `softrouter-privhelper` service for least-privilege execution.
