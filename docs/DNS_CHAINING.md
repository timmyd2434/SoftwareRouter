# Using Unbound with AdGuard Home or Pi-hole

SoftRouter can run **AdGuard Home** (or **Pi-hole**) together with **Unbound** and **DNS Privacy (DoT)** without a port 53 conflict.

---

## How It Works

```text
LAN Clients (:53)
      │
      ▼
AdGuard Home / Pi-hole (:53)   ◀── Ad-blocking, blocklists & query analytics
      │
      ▼  (Upstream DNS: 127.0.0.1:5335)
Unbound (127.0.0.1:5335)       ◀── Recursive resolution, DNSSEC & optional DoT
```

* **`dnsmasq`** runs in DHCP-only mode (`port=0` in `/etc/dnsmasq.d/adguard-compat.conf`) so it does not bind port 53.
* **AdGuard Home / Pi-hole** owns port `53` on the LAN and handles filtering and analytics.
* **Unbound** is automatically configured via `/etc/unbound/unbound.conf.d/softrouter.conf` to bind only to `127.0.0.1:5335` (`access-control: 127.0.0.0/8 allow`).
* When **DNS Privacy (DoT)** is enabled in **Settings**, SoftRouter automatically adds a `forward-zone` with `forward-tls-upstream: yes` (Cloudflare, Quad9, or Google) to Unbound and restarts `unbound`.

---

## Setup Steps

1. In **Settings → Ad-Blocking & DNS**, select **AdGuard Home** (or **Pi-hole**) and click **Apply DNS Choice**.
2. *(Optional)* In **Settings → DNS Privacy (DoT/DoH)**, enable **DNS Encryption**, choose your provider, and click **Save Privacy Settings**.
3. Point your ad-blocker's upstream DNS to Unbound:
   * **AdGuard Home:** Open the AdGuard Home UI (`:3000`) → **Settings → DNS settings → Upstream DNS servers**, replace the list with:
     ```text
     127.0.0.1:5335
     ```
     and click **Apply**.
   * **Pi-hole:** Open the Pi-hole admin UI → **Settings → DNS**, uncheck public upstreams, set **Custom 1 (IPv4)** to:
     ```text
     127.0.0.1#5335
     ```
     and click **Save**.

---

## Verification

Confirm Unbound is listening on `127.0.0.1:5335` and resolving queries:

```bash
sudo systemctl status unbound
dig @127.0.0.1 -p 5335 example.com
```
