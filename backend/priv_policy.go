package main

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Per-command argument policy for the privileged executor.
//
// allowedCommands only says WHICH binaries may run. Several of them are
// root-equivalent if their arguments are unconstrained (systemd-run, cp, curl,
// tail, journalctl, mkdir, openvpn, "ip netns exec", ...). Every command below
// therefore has a policy that accepts only the argument shapes SoftRouter
// actually uses. Anything else is refused before sudo is ever invoked.
//
// A command with no policy entry is refused outright: adding a binary to
// allowedCommands without writing its policy fails closed.

type argPolicy func(args []string) error

var commandPolicies map[string]argPolicy

func init() {
	commandPolicies = map[string]argPolicy{
		"nft":             policyNft,
		"ip":              policyIp,
		"tc":              policyDenyTokens("exec", "-b", "-batch", "-force"),
		"systemctl":       policySystemctl,
		"sysctl":          policySysctl,
		"modprobe":        policyModprobe,
		"wg":              policyWg,
		"cloudflared":     policyCloudflared,
		"ping":            policyPing,
		"traceroute":      policyTraceroute,
		"journalctl":      policyJournalctl,
		"curl":            policyCurl,
		"pihole":          policyPihole,
		"cscli":           policyExact([]string{"decisions", "list", "-o", "json"}),
		"tail":            policyTail,
		"./easyrsa":       policyEasyRSA,
		"openvpn":         policyOpenVPN,
		"cp":              policyCp,
		"speedtest-cli":   policyExact([]string{"--json", "--secure"}),
		"uptime":          policyExact([]string{"-p"}),
		"suricata-update": policyExact([]string{"--no-merge"}),
		"ss":              policyExact([]string{"-tunap"}),
		"netstat":         policyExact([]string{"-tunap"}),
		"dnsmasq":         policyDnsmasq,
		"radvd":           policyRadvd,
		"conntrack":       policyConntrack,
		"update.sh":       policyUpdateScript,
		"./update.sh":     policyUpdateScript,
		"systemd-run":     policySystemdRun,
		"tcpdump":         policyTcpdump,
	}
}

// ---------------------------------------------------------------- helpers

var (
	safeUnitRe        = regexp.MustCompile(`^[A-Za-z0-9@._-]+$`)
	ifaceRe           = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,32}$`)
	countryListPathRe = regexp.MustCompile(`^/etc/softrouter/country-ip-lists/[A-Z]{2}\.txt$`)
	bondModeValues    = map[string]bool{
		"0": true, "1": true, "2": true, "3": true, "4": true, "5": true, "6": true,
		"balance-rr": true, "active-backup": true, "balance-xor": true,
		"broadcast": true, "802.3ad": true, "balance-tlb": true, "balance-alb": true,
	}
)

func isValidIPAddr(s string) bool {
	return net.ParseIP(s) != nil
}

func isValidIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func isValidRouteTarget(s string) bool {
	return s == "default" || isValidIPOrCIDR(s)
}

func isPositiveIntRange(s string, min, max int) bool {
	n, err := strconv.Atoi(s)
	return err == nil && strconv.Itoa(n) == s && n >= min && n <= max
}

func policyIp(args []string) error {
	if len(args) > 0 && (args[0] == "-4" || args[0] == "-6") {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("ip requires a subcommand")
	}
	switch args[0] {
	case "addr":
		switch {
		case len(args) == 1:
			return nil
		case len(args) == 2 && args[1] == "show":
			return nil
		case len(args) == 3 && args[1] == "show" && ifaceRe.MatchString(args[2]):
			return nil
		case len(args) == 5 && (args[1] == "add" || args[1] == "del") &&
			isValidIPOrCIDR(args[2]) && args[3] == "dev" && ifaceRe.MatchString(args[4]):
			return nil
		}
	case "route":
		switch {
		case len(args) == 2 && args[1] == "show":
			return nil
		case len(args) == 3 && args[1] == "show" && args[2] == "default":
			return nil
		case len(args) == 3 && args[1] == "flush" && args[2] == "cache":
			return nil
		case len(args) == 5 && args[1] == "del" && isValidRouteTarget(args[2]) &&
			args[3] == "via" && isValidIPAddr(args[4]):
			return nil
		case len(args) == 7 && args[1] == "replace" && args[2] == "default" &&
			args[3] == "dev" && ifaceRe.MatchString(args[4]) &&
			args[5] == "table" && isPositiveIntRange(args[6], 1, 32766):
			return nil
		case len(args) >= 5 && args[1] == "replace" && isValidRouteTarget(args[2]) &&
			args[3] == "via" && isValidIPAddr(args[4]):
			i := 5
			if i+1 < len(args) && args[i] == "dev" && ifaceRe.MatchString(args[i+1]) {
				i += 2
			}
			if i+1 < len(args) && args[i] == "metric" && isPositiveIntRange(args[i+1], 1, 65535) {
				i += 2
			}
			if i == len(args) {
				return nil
			}
		case len(args) >= 12 && args[1] == "replace" && args[2] == "default" &&
			args[3] == "scope" && args[4] == "global" && (len(args)-5)%7 == 0:
			ok := true
			for i := 5; i < len(args); i += 7 {
				if args[i] != "nexthop" || args[i+1] != "via" || !isValidIPAddr(args[i+2]) ||
					args[i+3] != "dev" || !ifaceRe.MatchString(args[i+4]) ||
					args[i+5] != "weight" || !isPositiveIntRange(args[i+6], 1, 256) {
					ok = false
					break
				}
			}
			if ok {
				return nil
			}
		}
	case "link":
		switch {
		case len(args) == 3 && args[1] == "show" && ifaceRe.MatchString(args[2]):
			return nil
		case len(args) == 3 && (args[1] == "del" || args[1] == "delete") && ifaceRe.MatchString(args[2]):
			return nil
		case len(args) == 4 && (args[1] == "del" || args[1] == "delete") && args[2] == "dev" && ifaceRe.MatchString(args[3]):
			return nil
		case len(args) == 6 && args[1] == "add" && args[2] == "name" && ifaceRe.MatchString(args[3]) &&
			args[4] == "type" && (args[5] == "bridge" || args[5] == "ifb"):
			return nil
		case len(args) == 7 && args[1] == "add" && ifaceRe.MatchString(args[2]) &&
			args[3] == "type" && args[4] == "bond" && args[5] == "mode" && bondModeValues[args[6]]:
			return nil
		case len(args) == 10 && args[1] == "add" && args[2] == "link" && ifaceRe.MatchString(args[3]) &&
			args[4] == "name" && ifaceRe.MatchString(args[5]) && args[6] == "type" && args[7] == "vlan" &&
			args[8] == "id" && isPositiveIntRange(args[9], 1, 4094):
			return nil
		case len(args) >= 4 && args[1] == "set":
			i := 2
			if i < len(args) && args[i] == "dev" {
				i++
			}
			if i >= len(args) || !ifaceRe.MatchString(args[i]) {
				return fmt.Errorf("ip link set requires a valid interface")
			}
			rest := args[i+1:]
			switch {
			case len(rest) == 1 && (rest[0] == "up" || rest[0] == "down" || rest[0] == "nomaster"):
				return nil
			case len(rest) == 2 && rest[0] == "master" && ifaceRe.MatchString(rest[1]):
				return nil
			case len(rest) == 4 && rest[0] == "type" && rest[1] == "bond":
				if check, ok := bondOptions[rest[2]]; ok && check(rest[3]) {
					return nil
				}
			case len(rest) == 4 && rest[0] == "type" && rest[1] == "bridge" &&
				rest[2] == "stp_state" && (rest[3] == "0" || rest[3] == "1"):
				return nil
			}
		}
	case "rule":
		switch {
		case len(args) == 6 && args[1] == "add" && args[2] == "from" && isValidIPOrCIDR(args[3]) &&
			(args[4] == "lookup" || args[4] == "table") && isPositiveIntRange(args[5], 1, 32766):
			return nil
		case len(args) == 4 && args[1] == "del" &&
			(args[2] == "lookup" || args[2] == "table") && isPositiveIntRange(args[3], 1, 32766):
			return nil
		}
	}
	return fmt.Errorf("ip arguments are not permitted")
}

func policyExact(want []string) argPolicy {
	return func(args []string) error {
		if len(args) != len(want) {
			return fmt.Errorf("unexpected arguments")
		}
		for i := range want {
			if args[i] != want[i] {
				return fmt.Errorf("unexpected argument %q", args[i])
			}
		}
		return nil
	}
}

func policyDenyTokens(deny ...string) argPolicy {
	set := map[string]bool{}
	for _, d := range deny {
		set[d] = true
	}
	return func(args []string) error {
		for _, a := range args {
			if set[a] {
				return fmt.Errorf("argument %q is not permitted", a)
			}
		}
		return nil
	}
}

// pathUnder reports whether p is an absolute, clean path inside one of dirs.
func pathUnder(p string, dirs ...string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	for _, d := range dirs {
		if p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

func tmpDirs() []string {
	d := os.TempDir()
	if d == "" {
		d = "/tmp"
	}
	return []string{d, "/tmp"}
}

// ---------------------------------------------------------------- policies

func policyNft(args []string) error {
	i := 0
	sawFile := false
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		switch args[i] {
		case "-j", "-c", "-a", "-n", "-s":
			i++
		case "-f":
			if i+1 >= len(args) {
				return fmt.Errorf("nft -f needs a file")
			}
			if !pathUnder(args[i+1], append(tmpDirs(), "/etc/softrouter", "/etc/nftables.conf")...) {
				return fmt.Errorf("nft -f file outside permitted locations")
			}
			sawFile = true
			i += 2
		default:
			return fmt.Errorf("nft option %q is not permitted", args[i])
		}
	}
	if i >= len(args) {
		if sawFile {
			return nil // `nft [-c] -f file`
		}
		return fmt.Errorf("nft requires a command")
	}
	if sawFile {
		return fmt.Errorf("nft -f cannot be combined with a command")
	}
	switch args[i] {
	case "list", "add", "delete", "flush", "insert", "replace":
		return nil
	}
	return fmt.Errorf("nft command %q is not permitted", args[i])
}

var systemctlActions = map[string]bool{
	"start": true, "stop": true, "restart": true, "reload": true,
	"reload-or-restart": true, "enable": true, "disable": true,
	"is-active": true, "show": true, "daemon-reload": true,
}

var systemctlUnits = map[string]bool{
	"dnsmasq": true, "unbound": true, "AdGuardHome": true, "adguardhome": true,
	"pihole-FTL": true, "suricata": true, "crowdsec": true, "unifi": true,
	"cloudflared": true, "openvpn": true, "miniupnpd": true, "frr": true,
	"radvd": true, "systemd-resolved": true, "softrouter-discovery": true,
}

var systemctlUnitPrefixes = []string{"wg-quick@", "openvpn-client@", "openvpn-server@"}

func systemctlUnitAllowed(u string) bool {
	u = strings.TrimSuffix(u, ".service")
	if !safeUnitRe.MatchString(u) {
		return false
	}
	if systemctlUnits[u] {
		return true
	}
	for _, p := range systemctlUnitPrefixes {
		if strings.HasPrefix(u, p) && len(u) > len(p) {
			return true
		}
	}
	return false
}

func policySystemctl(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("systemctl requires an action")
	}
	if !systemctlActions[args[0]] {
		return fmt.Errorf("systemctl action %q is not permitted", args[0])
	}
	if args[0] == "daemon-reload" {
		if len(args) != 1 {
			return fmt.Errorf("daemon-reload takes no arguments")
		}
		return nil
	}
	if len(args) < 2 {
		return fmt.Errorf("systemctl %s requires a unit", args[0])
	}
	if !systemctlUnitAllowed(args[1]) {
		return fmt.Errorf("systemctl unit %q is not permitted", args[1])
	}
	for _, extra := range args[2:] {
		if extra != "--property=ActiveEnterTimestamp" && extra != "--no-pager" {
			return fmt.Errorf("systemctl option %q is not permitted", extra)
		}
	}
	return nil
}

var sysctlKeys = map[string]bool{
	"net.ipv4.ip_forward":                    true,
	"net.ipv4.conf.all.route_localnet":       true,
	"net.ipv4.conf.default.route_localnet":   true,
	"net.netfilter.nf_conntrack_acct":        true,
}

func policySysctl(args []string) error {
	if len(args) != 2 || args[0] != "-w" {
		return fmt.Errorf("only `sysctl -w key=value` is permitted")
	}
	k, v, ok := strings.Cut(args[1], "=")
	if !ok || !sysctlKeys[k] || (v != "0" && v != "1") {
		return fmt.Errorf("sysctl setting %q is not permitted", args[1])
	}
	return nil
}

func policyModprobe(args []string) error {
	if len(args) == 1 && (args[0] == "bonding" || args[0] == "nf_conntrack") {
		return nil
	}
	return fmt.Errorf("modprobe module is not permitted")
}

func policyWg(args []string) error {
	switch {
	case len(args) == 1 && (args[0] == "genkey" || args[0] == "pubkey" || args[0] == "show"):
		return nil
	// wg set wg0 peer <key> allowed-ips 10.8.0.N/32   |   wg set wg0 peer <key> remove
	case len(args) == 6 && args[0] == "set" && args[1] == "wg0" && args[2] == "peer" &&
		wgKeyRe.MatchString(args[3]) && args[4] == "allowed-ips" && wgPeerAddrOK(args[5]):
		return nil
	case len(args) == 5 && args[0] == "set" && args[1] == "wg0" && args[2] == "peer" &&
		wgKeyRe.MatchString(args[3]) && args[4] == "remove":
		return nil
	}
	return fmt.Errorf("wg arguments are not permitted")
}

func wgPeerAddrOK(a string) bool {
	m := wgPeerAddrRe.FindStringSubmatch(a)
	if m == nil {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n >= 2 && n <= 254
}

func policyCloudflared(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "--version":
		return nil
	case len(args) == 2 && args[0] == "service" && args[1] == "uninstall":
		return nil
	case len(args) == 3 && args[0] == "service" && args[1] == "install" && isValidCloudflareToken(args[2]):
		return nil
	}
	return fmt.Errorf("cloudflared arguments are not permitted")
}

func validDiagTarget(t string) bool {
	return t != "" && !strings.HasPrefix(t, "-") && validateHostOrIP(t) == nil
}

func policyPing(args []string) error {
	// ping [-I iface] -c N -W N target
	i := 0
	if len(args) >= 2 && args[0] == "-I" {
		if !ifaceRe.MatchString(args[1]) {
			return fmt.Errorf("invalid interface")
		}
		i = 2
	}
	rest := args[i:]
	if len(rest) != 5 || rest[0] != "-c" || rest[2] != "-W" {
		return fmt.Errorf("unexpected ping arguments")
	}
	if n, err := strconv.Atoi(rest[1]); err != nil || n < 1 || n > 10 {
		return fmt.Errorf("invalid ping count")
	}
	if n, err := strconv.Atoi(rest[3]); err != nil || n < 1 || n > 10 {
		return fmt.Errorf("invalid ping wait")
	}
	if !validDiagTarget(rest[4]) {
		return fmt.Errorf("invalid ping target")
	}
	return nil
}

func policyTraceroute(args []string) error {
	if len(args) != 5 || args[0] != "-w" || args[1] != "2" || args[2] != "-m" || args[3] != "15" {
		return fmt.Errorf("unexpected traceroute arguments")
	}
	if !validDiagTarget(args[4]) {
		return fmt.Errorf("invalid traceroute target")
	}
	return nil
}

func policyJournalctl(args []string) error {
	// journalctl -u softrouter -n N --no-pager
	if len(args) == 5 && args[0] == "-u" && args[1] == "softrouter" && args[2] == "-n" && args[4] == "--no-pager" {
		if n, err := strconv.Atoi(args[3]); err != nil || n < 1 || n > 5000 {
			return fmt.Errorf("invalid line count")
		}
		return nil
	}
	// journalctl -k -n N -o short-unix --no-pager (for Device Access learn mode kernel nft logs)
	if len(args) == 6 && args[0] == "-k" && args[1] == "-n" && args[3] == "-o" && args[4] == "short-unix" && args[5] == "--no-pager" {
		if n, err := strconv.Atoi(args[2]); err != nil || n < 1 || n > 2000 {
			return fmt.Errorf("invalid line count")
		}
		return nil
	}
	return fmt.Errorf("only the softrouter unit log or bounded kernel logs may be read")
}

var curlFlagSet = map[string]bool{"-f": true, "-s": true, "-S": true, "-L": true, "-fsSL": true, "-sSL": true}

func policyCurl(args []string) error {
	var url, out string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case curlFlagSet[a]:
		case a == "-m" && i+1 < len(args):
			if n, err := strconv.Atoi(args[i+1]); err != nil || n < 1 || n > 300 {
				return fmt.Errorf("invalid curl timeout")
			}
			i++
		case a == "-o" && i+1 < len(args):
			out = args[i+1]
			i++
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("curl option %q is not permitted", a)
		default:
			if url != "" {
				return fmt.Errorf("only one URL is permitted")
			}
			url = a
		}
	}
	if url == "" {
		return fmt.Errorf("curl requires a URL")
	}
	if !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("curl URL must use https://")
	}
	if out != "" && out != "/tmp/cloudflare.gpg" && !countryListPathRe.MatchString(out) {
		return fmt.Errorf("curl output path is not permitted")
	}
	return nil
}

func policyPihole(args []string) error {
	if len(args) == 1 && (args[0] == "enable" || args[0] == "-v") {
		return nil
	}
	return fmt.Errorf("pihole arguments are not permitted")
}

func policyTail(args []string) error {
	// tail -n N /var/log/suricata/eve.json
	if len(args) != 3 || args[0] != "-n" || args[2] != "/var/log/suricata/eve.json" {
		return fmt.Errorf("only the Suricata eve log may be tailed")
	}
	if n, err := strconv.Atoi(args[1]); err != nil || n < 1 || n > 5000 {
		return fmt.Errorf("invalid line count")
	}
	return nil
}

func policyEasyRSA(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("easyrsa requires a command")
	}
	i := 0
	if args[0] == "--batch" {
		i = 1
	}
	rest := args[i:]
	if len(rest) == 0 {
		return fmt.Errorf("easyrsa requires a command")
	}
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			return fmt.Errorf("easyrsa option %q is not permitted", a)
		}
	}
	switch rest[0] {
	case "init-pki", "gen-dh", "gen-crl":
		return nil
	case "build-ca":
		if len(rest) == 2 && rest[1] == "nopass" {
			return nil
		}
	case "build-server-full", "build-client-full":
		if len(rest) == 3 && safeUnitRe.MatchString(rest[1]) && rest[2] == "nopass" {
			return nil
		}
	case "revoke":
		if len(rest) == 2 && safeUnitRe.MatchString(rest[1]) {
			return nil
		}
	}
	return fmt.Errorf("easyrsa arguments are not permitted")
}

func policyOpenVPN(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "--version":
		return nil
	case len(args) == 3 && args[0] == "--genkey" && args[1] == "--secret" && args[2] == "ta.key":
		return nil
	}
	return fmt.Errorf("openvpn arguments are not permitted")
}

func policyCp(args []string) error {
	if len(args) == 3 && args[0] == "-r" && args[1] == "/usr/share/easy-rsa" &&
		strings.TrimSuffix(args[2], "/") == "/etc/openvpn/easy-rsa" {
		return nil
	}
	return fmt.Errorf("cp is only permitted to initialize /etc/openvpn/easy-rsa")
}

func policyDnsmasq(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "-v":
		return nil
	case len(args) == 2 && args[0] == "--test" && strings.HasPrefix(args[1], "--conf-file=") &&
		pathUnder(strings.TrimPrefix(args[1], "--conf-file="), tmpDirs()...):
		return nil
	case len(args) == 4 && args[0] == "-C" && args[2] == "-x" &&
		pathUnder(args[1], "/run/softrouter") && pathUnder(args[3], "/run/softrouter"):
		return nil
	}
	return fmt.Errorf("dnsmasq arguments are not permitted")
}

func policyRadvd(args []string) error {
	if len(args) == 2 && args[0] == "--configtest" && strings.HasPrefix(args[1], "--config=") &&
		pathUnder(strings.TrimPrefix(args[1], "--config="), tmpDirs()...) {
		return nil
	}
	return fmt.Errorf("radvd arguments are not permitted")
}

func policyConntrack(args []string) error {
	if (len(args) == 1 && args[0] == "-L") ||
		(len(args) == 3 && args[0] == "-L" && args[1] == "-o" && args[2] == "extended") {
		return nil
	}
	return fmt.Errorf("conntrack arguments are not permitted")
}

// updateScriptArgsOK checks the optional `--branch main|Dev [--force]` tail.
func updateScriptArgsOK(args []string) bool {
	if len(args) < 2 || args[0] != "--branch" || (args[1] != "main" && args[1] != "Dev") {
		return false
	}
	rest := args[2:]
	return len(rest) == 0 || (len(rest) == 1 && rest[0] == "--force")
}

func policyUpdateScript(args []string) error {
	if !updateScriptArgsOK(args) {
		return fmt.Errorf("update.sh arguments are not permitted")
	}
	return nil
}

var (
	sysdUnitRe = regexp.MustCompile(`^--unit=softrouter-update-[0-9]{1,12}$`)
	sysdPropRe = regexp.MustCompile(`^(WorkingDirectory|Environment)=[A-Za-z0-9_./:=@+-]*$`)
)

func fileOwnerIDs(fi os.FileInfo) (uid, gid uint32, ok bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, st.Gid, true
	}
	return 0, 0, false
}

// policySystemdRun only accepts the exact invocation applyUpdate() builds:
// a transient oneshot unit that runs <repo>/update.sh with a fixed property set.
func policySystemdRun(args []string) error {
	if len(args) < 4 || !sysdUnitRe.MatchString(args[0]) || args[1] != "--no-block" || args[2] != "--service-type=oneshot" {
		return fmt.Errorf("systemd-run is only permitted for SoftRouter updates")
	}
	repo := filepath.Clean(getRepoDir())
	if repo == "" || repo == "." {
		return fmt.Errorf("systemd-run cannot verify SoftRouter repository location")
	}
	i := 3
	for i+1 < len(args) && args[i] == "-p" {
		if !sysdPropRe.MatchString(args[i+1]) {
			return fmt.Errorf("systemd-run property %q is not permitted", args[i+1])
		}
		if strings.HasPrefix(args[i+1], "WorkingDirectory=") {
			wd := strings.TrimPrefix(args[i+1], "WorkingDirectory=")
			if filepath.Clean(wd) != repo {
				return fmt.Errorf("systemd-run WorkingDirectory %q does not match repository", wd)
			}
		}
		i += 2
	}
	if i >= len(args) {
		return fmt.Errorf("systemd-run requires the update script")
	}
	script := args[i]
	if !filepath.IsAbs(script) || filepath.Clean(script) != script {
		return fmt.Errorf("systemd-run may only run update.sh")
	}
	if pathUnder(script, append(tmpDirs(), "/var/tmp", "/dev/shm", "/run/softrouter")...) {
		return fmt.Errorf("systemd-run may not execute scripts in temporary directories")
	}
	if script != filepath.Join(repo, "update.sh") {
		return fmt.Errorf("systemd-run may only run the repository update.sh")
	}
	// When running as root (live helper), verify on disk that update.sh is a regular,
	// non-world-writable file and is neither owned by nor group-owned by softrouter.
	if os.Getuid() == 0 {
		fi, err := os.Lstat(script)
		if err != nil {
			return fmt.Errorf("systemd-run update script not accessible: %w", err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0002 != 0 {
			return fmt.Errorf("systemd-run update script has unsafe file type or permissions")
		}
		if srUser, err := user.Lookup("softrouter"); err == nil {
			if uid, gid, ok := fileOwnerIDs(fi); ok && (fmt.Sprint(uid) == srUser.Uid || fmt.Sprint(gid) == srUser.Gid) {
				return fmt.Errorf("systemd-run update script must not be owned by softrouter")
			}
		}
	}
	if !updateScriptArgsOK(args[i+1:]) {
		return fmt.Errorf("update.sh arguments are not permitted")
	}
	return nil
}

// policyTcpdump allows only bounded packet captures written to stdout (-w -)
// on a valid interface, with at most a simple safe BPF filter.
func policyTcpdump(args []string) error {
	// Expected: -i <iface> -c <1..500> -nn -s 1500 -w - [filter...]
	if len(args) < 9 || len(args) > 11 {
		return fmt.Errorf("tcpdump argument count not permitted")
	}
	if args[0] != "-i" || !isValidInterfaceName(args[1]) {
		return fmt.Errorf("tcpdump invalid interface")
	}
	if args[2] != "-c" {
		return fmt.Errorf("tcpdump packet count required")
	}
	c, err := strconv.Atoi(args[3])
	if err != nil || c < 1 || c > 500 {
		return fmt.Errorf("tcpdump packet count must be 1..500")
	}
	if args[4] != "-nn" || args[5] != "-s" || args[6] != "1500" || args[7] != "-w" || args[8] != "-" {
		return fmt.Errorf("tcpdump flags must be -nn -s 1500 -w -")
	}
	tail := args[9:]
	switch len(tail) {
	case 0:
		return nil
	case 1:
		switch tail[0] {
		case "tcp", "udp", "icmp", "arp":
			return nil
		}
	case 2:
		if tail[0] == "port" {
			if p, err := strconv.Atoi(tail[1]); err == nil && p >= 1 && p <= 65535 {
				return nil
			}
		} else if tail[0] == "host" && net.ParseIP(tail[1]) != nil {
			return nil
		}
	}
	return fmt.Errorf("tcpdump filter not permitted")
}
