# Device Access (step 1: registering devices)

Devices on Guest / IoT networks cannot be seen from your LAN, so an app on your phone cannot find a
smart TV or speaker there. Device Access is being built so you can pick a device and let your phone
use it, opening only what that device needs. **This first step only registers devices.** It does not
change the firewall. Choosing what a device can be used for (for example a Roku remote) comes later;
the plan is in `DEVICE_ACCESS_DESIGN.md`.

## What registering does

Open **Device Access** in the sidebar and choose **Add Device**:

1. Pick a device seen on an isolated network, or enter its MAC address and choose its network.
2. Give it a label. The label is the device's name everywhere in the dashboard.

SoftRouter then gives the device a **fixed address**. If the device is already using a suitable live address
(inside that network and not claimed by anything else), that address simply becomes its fixed address and
nothing needs to change on the device. Otherwise (for example if it is offline) it picks the lowest free address above that network's DHCP
pool, skipping addresses already reserved, leased, in the ARP table, or used by the router. It is written
as an ordinary DHCP reservation, so it also shows on the DHCP page. You never need to type an address.

A device that already holds a different address keeps it until it asks for a new one. The screen shows
**Reconnect it** until the device is using its fixed address. Turn the device off for a minute, or switch its
Wi-Fi off and on. Some devices (a restart may not be enough) ask for their old address again and keep it
until the lease expires; if one stays on its old address, tell me and we will look at what it sends.

If the device already has a reservation you made yourself on that network, it is reused and is never deleted
when you remove the device.

## Removing a device

Removing a device releases the reservation SoftRouter created. A reservation you made yourself, or one you
edited after registering, is left alone.

## Notes and limits

- IPv4 only for now.
- The address is chosen from the reservations, leases and ARP table. It is not probed on the wire, so an
  idle device with a hand-typed address that never appears in any of those can still collide.
- Registered devices are stored in `/etc/softrouter/device_access.json`; their labels live in the existing
  device names file, and their reservations in the DHCP configuration.
- Devices must be on a network labelled Guest, IoT or Isolated (Interfaces page).
