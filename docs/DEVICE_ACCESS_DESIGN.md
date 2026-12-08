# Device access across networks: design draft

Status: **Roku (including Private Listening & WoL) and Google Cast/Home support are implemented**; Alexa local behavior remains unimplemented/under research.

## 1. Goal

Isolated networks (Guest/IoT) cannot be seen from the LAN, so apps on a phone cannot find or control
devices on them (for example a Roku TV, later Google Cast and Alexa devices). The feature lets a person
pick a device in the web interface, choose what they want to do with it, and have SoftRouter make that
work with the smallest possible hole in the isolation. It must be usable by people other than the
owner, so it cannot assume network expertise.

Out of scope for now: IPv6 and Matter/Thread devices, per-phone restrictions, a "controller" entry for
Home Assistant (the owner will put Home Assistant on the IoT VLAN directly).

## 2. Decisions made with the owner

1. **Device first, then the app on that device.** The screen starts from the device, then offers the
   features available for it (for example Roku: remote control, private listening).
2. **The MAC address is the device's identity.** It gets a user-visible label. The project already keeps a
   per-MAC name and type, which should be reused.
3. **IP addresses are hidden from the user but made static automatically** (a DHCP reservation created
   by the backend). The firewall uses the reserved address. It may appear only in a collapsed details view.
4. **Who may use a device is decided by network**, chosen per device from a checklist of non-WAN,
   non-isolated interfaces/subnets (**none ticked by default**). Finer control (specific phones) is a later
   possibility; phone MAC addresses are randomized, so it is not a first-version feature.
5. **The first version covers Roku only.** Google Cast and Alexa follow. The design must not block them.
6. **Discovery uses our own small service**, not avahi.
7. **No code until the plan is agreed.** Questions are asked, not assumptions made.
8. **Access is per device, never "any device that answers".** Nothing opens until someone registers a
   specific device.
9. **The backend picks the reserved address on its own**: adopts the device's current live address when
   it is on that network and unclaimed by anything else, otherwise chooses the lowest free address above the
   network's dynamic pool, skipping reserved, leased, ARP-visible and router addresses.
10. **M2 scope confirmations (2026-12-06):**
    - IPv6 isolation rules on Guest/IoT networks stay unchanged for M2.
    - Private listening stays deferred to M3 (learn mode).
    - Randomized/locally-administered MACs surface a simple UI note/warning when registered.

## 3. Verified facts

| Fact | Evidence |
|---|---|
| The Roku app finds a TV with an SSDP search: UDP multicast to `239.255.255.250:1900`, `ST: roku:ecp`, `MX: 2`, `MAN: "ssdp:discover"`. | Roku's developer documentation, and **observed on the owner's network** (12 requests from the phone in 30 seconds). |
| Roku control is HTTP on TCP **8060** (External Control Protocol). | Roku's developer documentation. |
| With the router joined to the SSDP group on the phones' network, the phone's searches **reach the router**. UniFi is not filtering the multicast. | Owner's test, 2026-11-28. |
| The Roku app does not see a TV on another network, and devices on different VLANs (separate SSIDs) cannot see each other. | Owner's observation. |
| avahi can limit interfaces (`allow-interfaces`) and filter by service type (`reflect-filters`), but reflects between all allowed networks: no per-device filter, not one-way, no SSDP. | avahi-daemon.conf manual page. |

## 4. Verified vs. Not yet verified

- **Roku private listening (verified 2026-12-06 on Livingroom TV):** Confirmed via Learn mode capture
  `192.168.20.24:55869 -> 192.168.1.29:46597` (`UDP`, `45 packets`). Once control/WebSocket is open on TCP `8060`,
  the TV initiates an unprivileged UDP audio stream (`1024-65535 -> 1024-65535`) back to the phone.
- **Roku wake from standby:** When the TV is powered off with Fast TV Start disabled (or relies on Wake-on-LAN
  broadcast), the phone cannot turn the TV on across L3/VLAN boundaries; once awake, discovery + control work.
- **Google Cast (verified 2026-12-06 on Google Nest Hub):** Cross-network mDNS discovery (`224.0.0.251:5353`) +
  TCP `8008, 8009, 8443` + UDP `32768-61000` confirmed functional across `eno1` <-> `eno1.20`.
- **Alexa's local behavior**, and whether Matter devices work across networks at all. Not researched.

## 5. Architecture (M2+)

### 5.1 Concepts

- **Device**: MAC, label, the isolated network it is on, reserved IPv4 address, enabled features, and
  `source_networks` (checklist of non-WAN, non-isolated interfaces/subnets allowed to use it; **none
  ticked by default**).
- **Preset**: data describing one app or protocol: how the device is discovered, which connections to allow
  and in which direction, and **which real devices it was verified on**. A preset nobody has tested is shown as
  unverified. New presets are data files, not code.

### 5.2 Data model

```json
{
  "devices": [{
    "mac": "aa:bb:cc:dd:ee:ff",
    "interface": "eno1.20",
    "reserved_ip": "192.168.20.101",
    "reservation_managed": true,
    "added_at": "2026-12-06T10:00:00Z",
    "features": [{ "preset": "roku" }],
    "source_networks": ["br0"],
    "enabled": true
  }]
}
```

Stored in `/etc/softrouter/device_access.json`; saved atomically; rolled back if the firewall rejects it,
just as guest exceptions already are.

### 5.3 Discovery service

- A separate systemd unit running the same binary (`softrouter-backend discovery`), with its own
  restrictions. It parses packets from IoT devices, the least trusted machines on the network, so a bug
  there must not be able to stall or take down the web dashboard.
- For Roku it listens for `roku:ecp` searches on the **selected source networks only** and, if a registered
  device matches, replies by unicast to the phone with the device's address on port 8060. It never forwards
  multicast. Unregistered devices stay invisible.
- It learns the real reply by sending the same search once on the isolated network and caching the answer.
- It needs no root: joining multicast groups and binding high ports are unprivileged (`CAP_NET_BIND_SERVICE`
  or `net.ipv4.ip_unprivileged_port_start` / high reply port, or `CAP_NET_BIND_SERVICE` if replying from
  1900; packet size and per-source rate limits are required).

### 5.4 Firewall rules generated per device (Roku example)

- Forward: `iifname <src_iface> ip saddr <src_cidr> ip daddr <reserved_ip> tcp dport 8060 accept`.
- Input, for the router's own question only: the device may answer the router's search from its port 1900
  (`iifname <iot_iface> ip saddr <reserved_ip> udp sport 1900 accept`). A reply to a multicast search is not
  matched by connection tracking, so without this narrow rule the learning step fails silently.
- Everything else stays dropped. Return connections from the device (private listening) are a separate
  opt-in in M3, scoped to that device and the selected networks, and only after they have been measured.
- Every rule carries a counter and a comment naming the device.

### 5.5 Security rules for this feature

- Off by default, one device at a time, and only the ports the chosen preset needs.
- Custom ports only behind an advanced switch, with limits, and written to the audit log.
- The discovery service answers only for registered devices, only on selected networks, never reflects
  the isolated network's records outward, and has no ability to change firewall rules itself.
- Firewall changes go through the existing helper and generator; do not add a second path to `nft`.

## 6. Milestones

1. **Device registry and reservations**, with the device list and labels. No firewall changes.
   **Built** (`device-access-m1` + keep-address adoption fix).
2. **Roku control path:** discovery responder (`softrouter-backend discovery` + systemd unit) plus the
   port 8060 forward / UDP sport 1900 input rules, `source_networks` UI checklist, and randomized-MAC warning.
   *Accepted when:* a test between two network namespaces shows the search answered and the control
   connection allowed, and the owner's real phone finds and controls the TV.
3. **Learn mode + measured flows for private listening:** **Built** — auto-expiring 5-minute `[DA-LEARN]` capture
   via `journalctl -k` plus opt-in `roku_private_listening` (`TV -> selected LAN` UDP `1024-65535` forward rule).
4. **Presets as data + Google Cast:** **Built & verified** — declarative preset catalog in
   `device_access_presets.go`, unified Roku preset (`Verified: true` on Roku TV), `google_cast` preset
   (`Verified: true` on Google Nest Hub), and scoped mDNS responder (`224.0.0.251:5353`) in `softrouter-discovery`.
5. **Custom ports, Home Assistant, Tuya/Merkury local, and Matter/IPv6:** **Built** — audit-logged bounded
   custom port rules (`max 8`, learn-flow promotion), optional `allowed_source_ips` controller filter +
   `home_assistant` preset (`TCP 8123`), `tuya_local` (`TCP 6668`, `UDP 6666-6667`), and `matter` (`TCP/UDP 5540`
   + IPv4/IPv6 mDNS `ff02::fb:5353`), with new presets marked unverified until tested on hardware.
