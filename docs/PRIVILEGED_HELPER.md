# Privileged helper (opt-in, stage 1)

`softrouter-privhelper.service` is a small root-only daemon (`softrouter-backend privhelper`)
that listens on a Unix socket, `/run/softrouter-priv/priv.sock` (directory `root:softrouter`
0750, socket 0660). The backend asks it to run commands, and it:

* checks the caller's uid with `SO_PEERCRED` (only root and the `softrouter` user are accepted);
* re-validates every command against the same allowlist and argument policy the backend uses
  (`validateCommand`), so a compromised backend cannot widen what is allowed;
* runs it with the same timeouts, a size cap on output, and an allowlisted working directory;
* offers file operations (write, append, mkdir, remove, copy, read) restricted to managed paths,
  with content checks (for example it rejects WireGuard hooks other than the scoped masquerade
  rule, dnsmasq script directives, and OpenVPN plugin/script directives).

## Current status

All root-interpreted system configs (`/etc/nftables.conf`, `/etc/dnsmasq.d/*`, `/etc/wireguard/wg0.conf`,
`/etc/frr/frr.conf`, `/etc/unbound/unbound.conf.d/softrouter.conf`, and `/sys` bonding settings) now
route through `writeRootConfig` / `removeManagedFile` in `backend/priv_config.go`, using the helper
whenever the backend runs without root.

The service unit is installed by `install.sh` and `update.sh`. See [NONROOT_CUTOVER.md](./NONROOT_CUTOVER.md)
for switching `softrouter.service` to run as the unprivileged `softrouter` user.

## Trying it

```
sudo systemctl enable --now softrouter-privhelper
sudo journalctl -u softrouter-privhelper -f     # every command is logged as it is run
```

Use the dashboard as usual (firewall, interfaces, VPN, DHCP). Commands now flow through the
helper, and any that the policy rejects show up in the journal as `command rejected`.
To go back: `sudo systemctl disable --now softrouter-privhelper`.

The update script stops and restarts the helper around binary replacement when it is enabled.

## Remaining work

* The helper unit has no sandboxing directives yet, because the commands it runs need broad
  access. They can be tightened incrementally as the command policy is narrowed further.
