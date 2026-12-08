# SoftRouter Documentation Index

Welcome to the SoftRouter documentation! All project guides and references live in `./docs/` (with [README.md](../README.md) at the repository root).

---

## Core Documentation

- **[Main README](../README.md)** — Feature overview, installation, and quick start.
- **[FAQ](FAQ.md)** — Common questions on setup, networking, VPN, DNS, backups, and updates.
- **[Troubleshooting Guide](TROUBLESHOOTING.md)** — Solutions for auth, network, DNS port 53, performance, and build issues.

---

## Security & Hardening

- **[Security & Hardening Guide](SECURITY.md)** — Multi-layered security overview (Suricata, CrowdSec, Fail2Ban, TLS).
- **[Hardening Changes](HARDENING.md)** — Debian 13 (Trixie) hardening, provisioning lockdown, Argon2id backups, and command policies.
- **[Privileged Helper](PRIVILEGED_HELPER.md)** — Root-only `softrouter-privhelper.service` Unix socket daemon and policy validation.
- **[Non-Root Cutover](NONROOT_CUTOVER.md)** — Switching `softrouter.service` to run as the unprivileged `softrouter` user.
- **[HTTPS/TLS Setup](HTTPS_SETUP.md)** & **[TLS Setup](TLS_SETUP.md)** — SSL/TLS encryption and certificate management.
- **[Fail2Ban Setup](FAIL2BAN_SETUP.md)** — Brute-force protection and IP banning.

---

## Networking & Access Guides

- **[Guest / IoT Network Isolation](GUEST_NETWORK.md)** — Isolated VLAN/interface rules, exceptions, and DNS/DoT/DoH controls.
- **[Unbound + AdGuard / Pi-hole Chaining](DNS_CHAINING.md)** — Running AdGuard Home or Pi-hole on `:53` chained to Unbound (`127.0.0.1:5335`) with optional DoT.
- **[Device Access](DEVICE_ACCESS.md)** — Cross-VLAN device registration and automatic DHCP reservations.
- **[Device Access Design](DEVICE_ACCESS_DESIGN.md)** — Architecture and protocol notes (Roku ECP/Private Listening, Google Cast, Alexa).

---

## Update & Maintenance

- **[Update Guide](README_UPDATE.md)** — Updating SoftRouter via `update.sh` or manually while preserving configuration.

---

## For Developers

- **[Frontend README](../frontend/README.md)** — React + Vite development setup and build process.
- **Backend**: Modular Go API server in `backend/` (handlers, `privhelper`, `nftables`, VPN, DHCP/DNS, and unit tests).

---

## Quick Help

- **Can't access web interface?** → [Troubleshooting Guide](TROUBLESHOOTING.md#web-interface-not-loading)
- **Installation failed?** → [FAQ - Installation](FAQ.md#installation--setup)
- **Forgot password?** → [Troubleshooting Guide](TROUBLESHOOTING.md#cannot-login--authentication-fails)
- **Port 53 conflict?** → [Troubleshooting Guide](TROUBLESHOOTING.md#port-53-conflict-dns)
