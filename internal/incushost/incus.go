package incushost

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	SysctlPath      = "/etc/sysctl.d/99-sistem-incus.conf"
	ModulesPath     = "/etc/modules-load.d/99-sistem-incus.conf"
	NftablesRuleDir = "/etc/nftables.d"
	NftablesPath    = "/etc/nftables.d/99-sistem-incus.nft"
	NftTableName    = "sistem_incus"
)

const sysctlContent = `# Managed by sistem-agent incus-host
fs.inotify.max_user_instances = 1048576
fs.inotify.max_user_watches = 1048576
fs.aio-max-nr = 1048576
kernel.keys.maxkeys = 2000
vm.max_map_count = 262144
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
`

const modulesContent = `# Managed by sistem-agent incus-host
overlay
br_netfilter
vhost_net
vhost_vsock
nbd
`

// NftablesRules returns the isolated nftables table that allows VMs/containers
// on incusbr* to access DHCP/DNS on the host and route to the internet, while
// blocking lateral connections from incusbr* to host IPs (SSH, local panels, etc.).
func NftablesRules() string {
	return `#!/usr/sbin/nft -f
table inet sistem_incus
delete table inet sistem_incus

table inet sistem_incus {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "incusbr*" ct state established,related accept
    iifname "incusbr*" udp dport { 53, 67, 68, 547 } accept
    iifname "incusbr*" tcp dport 53 accept
    iifname "incusbr*" icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
    iifname "incusbr*" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept
    iifname "incusbr*" drop
  }
}
`
}

func runCmd(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Enable installs Incus (if missing) from the official Zabbly repository along
// with Web UI, KVM/UEFI/TPM, storage tools, sysctl tuning, kernel modules, and
// isolated nftables VM->Host firewall rules.
func Enable(ctx context.Context) error {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	if _, err := exec.LookPath("incus"); err != nil {
		if err := installZabblyRepoAndIncus(ctx, env); err != nil {
			return err
		}
	} else {
		// Ensure hypervisor extras are present without disturbing existing Incus
		_ = installHypervisorExtras(ctx, env)
	}

	if err := ensureIncusInitialized(ctx); err != nil {
		return err
	}
	if err := configureHypervisorDefaults(ctx); err != nil {
		return err
	}
	if err := applyModulesAndSysctl(ctx); err != nil {
		return err
	}
	if err := ApplyFirewall(ctx); err != nil {
		return err
	}
	_ = EnsureForwardingAllowed(ctx)
	return EnsureRunning(ctx)
}

func installZabblyRepoAndIncus(ctx context.Context, env []string) error {
	if out, err := runCmd(ctx, env, "apt-get", "update", "-qq"); err != nil {
		return fmt.Errorf("apt-get update failed: %w (%s)", err, out)
	}
	if out, err := runCmd(ctx, env, "apt-get", "install", "-y", "-qq", "ca-certificates", "curl", "gnupg"); err != nil {
		return fmt.Errorf("installing prerequisites failed: %w (%s)", err, out)
	}

	_ = os.MkdirAll("/etc/apt/keyrings", 0755)
	if err := importZabblyGPGKey(ctx); err != nil {
		return err
	}

	codename := detectCodename()
	repoLine := fmt.Sprintf("deb [signed-by=/etc/apt/keyrings/zabbly.gpg] https://pkgs.zabbly.com/incus/stable %s main\n", codename)
	if err := os.WriteFile("/etc/apt/sources.list.d/zabbly-incus-stable.list", []byte(repoLine), 0644); err != nil {
		return err
	}

	if out, err := runCmd(ctx, env, "apt-get", "update", "-qq"); err != nil {
		return fmt.Errorf("apt-get update (zabbly) failed: %w (%s)", err, out)
	}
	if out, err := runCmd(ctx, env, "apt-get", "install", "-y",
		"incus", "incus-ui-canonical", "qemu-system", "ovmf", "swtpm",
		"zfsutils-linux", "btrfs-progs", "thin-provisioning-tools", "lvm2",
		"nftables", "uidmap", "rsync", "squashfs-tools"); err != nil {
		return fmt.Errorf("installing incus stack failed: %w (%s)", err, out)
	}
	return nil
}

func importZabblyGPGKey(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://pkgs.zabbly.com/key.asc", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading Zabbly GPG key failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading Zabbly GPG key failed: HTTP %d", resp.StatusCode)
	}
	keyData, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "gpg", "--dearmor", "--yes", "-o", "/etc/apt/keyrings/zabbly.gpg")
	cmd.Stdin = bytes.NewReader(keyData)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("importing Zabbly GPG key failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installHypervisorExtras(ctx context.Context, env []string) error {
	_, _ = runCmd(ctx, env, "apt-get", "update", "-qq")
	_, _ = runCmd(ctx, env, "apt-get", "install", "-y",
		"incus-ui-canonical", "qemu-system", "ovmf", "swtpm",
		"btrfs-progs", "thin-provisioning-tools", "lvm2",
		"nftables", "uidmap", "rsync", "squashfs-tools")
	return nil
}

func detectCodename() string {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "VERSION_CODENAME=") {
				c := strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"`)
				if c != "" {
					return c
				}
			}
		}
	}
	return "bookworm"
}

func ensureIncusInitialized(ctx context.Context) error {
	_ = EnsureRunning(ctx)
	_ = WaitReady(ctx)
	stOut, stErr := runCmd(ctx, nil, "incus", "storage", "list", "--format=csv")
	if stErr == nil && strings.TrimSpace(stOut) != "" {
		return nil // Storage already configured
	}
	netOut, netErr := runCmd(ctx, nil, "incus", "network", "list", "--format=csv")
	if netErr == nil {
		for _, line := range strings.Split(strings.TrimSpace(netOut), "\n") {
			if strings.Contains(line, ",YES,") {
				return nil // Managed network already configured
			}
		}
	}
	if initOut, err := runCmd(ctx, nil, "incus", "admin", "init", "--minimal"); err != nil {
		return fmt.Errorf("incus admin init --minimal failed: %w (%s)", err, initOut)
	}
	return nil
}

func configureHypervisorDefaults(ctx context.Context) error {
	addr, _ := runCmd(ctx, nil, "incus", "config", "get", "core.https_address")
	if strings.TrimSpace(addr) == "" {
		if out, err := runCmd(ctx, nil, "incus", "config", "set", "core.https_address", ":8443"); err != nil {
			return fmt.Errorf("setting core.https_address failed: %w (%s)", err, out)
		}
	}
	// Enable container nesting & autostart in default profile
	_, _ = runCmd(ctx, nil, "incus", "profile", "set", "default", "security.nesting=true")
	_, _ = runCmd(ctx, nil, "incus", "profile", "set", "default", "boot.autostart=true")
	return nil
}

func applyModulesAndSysctl(ctx context.Context) error {
	if err := os.WriteFile(ModulesPath, []byte(modulesContent), 0644); err != nil {
		return err
	}
	for _, mod := range []string{"overlay", "br_netfilter", "vhost_net", "vhost_vsock", "nbd"} {
		_, _ = runCmd(ctx, nil, "modprobe", mod)
	}
	if err := os.WriteFile(SysctlPath, []byte(sysctlContent), 0644); err != nil {
		return err
	}
	_, _ = runCmd(ctx, nil, "sysctl", "--system")
	return nil
}

func ApplyFirewall(ctx context.Context) error {
	if err := os.MkdirAll(NftablesRuleDir, 0755); err != nil {
		return err
	}
	rules := NftablesRules()
	if err := os.WriteFile(NftablesPath, []byte(rules), 0644); err != nil {
		return err
	}
	if out, err := runCmd(ctx, nil, "nft", "-c", "-f", NftablesPath); err != nil {
		return fmt.Errorf("nftables dry-run validation failed: %w (%s)", err, out)
	}
	// Ensure /etc/nftables.conf includes /etc/nftables.d/*.nft for reboot persistence
	if data, err := os.ReadFile("/etc/nftables.conf"); err == nil {
		if !strings.Contains(string(data), "/etc/nftables.d/") {
			updated := string(data) + "\ninclude \"/etc/nftables.d/*.nft\"\n"
			_ = os.WriteFile("/etc/nftables.conf", []byte(updated), 0644)
		}
	}
	_, _ = runCmd(ctx, nil, "systemctl", "enable", "nftables")
	if out, err := runCmd(ctx, nil, "nft", "-f", NftablesPath); err != nil {
		return fmt.Errorf("applying nftables rules failed: %w (%s)", err, out)
	}
	return nil
}

func Disable(ctx context.Context) error {
	_, _ = runCmd(ctx, nil, "nft", "delete", "table", "inet", NftTableName)
	if err := os.Remove(NftablesPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func EnsureRunning(ctx context.Context) error {
	if _, err := runCmd(ctx, nil, "systemctl", "is-active", "--quiet", "incus.service"); err != nil {
		if out, err2 := runCmd(ctx, nil, "systemctl", "start", "incus.socket", "incus.service"); err2 != nil {
			return fmt.Errorf("failed to start incus: %w (%s)", err2, out)
		}
	}
	return nil
}

func WaitReady(ctx context.Context) error {
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	_, err := runCmd(wctx, nil, "incus", "admin", "waitready", "--timeout=60")
	return err
}

func RunningInstances(ctx context.Context) []string {
	out, err := runCmd(ctx, nil, "incus", "list", "--format=csv", "-c", "ns")
	if err != nil || out == "" {
		return nil
	}
	var running []string
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ",", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[1]), "RUNNING") {
			running = append(running, strings.TrimSpace(parts[0]))
		}
	}
	return running
}

func GracefulShutdownAll(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, 130*time.Second)
	defer cancel()
	if _, err := runCmd(sctx, nil, "incus", "admin", "shutdown", "--timeout=120"); err != nil {
		_, _ = runCmd(sctx, nil, "incus", "stop", "--all", "--timeout=30")
	}
}

func EnsureInstancesStarted(ctx context.Context, names []string) []string {
	if len(names) == 0 {
		return nil
	}
	_ = EnsureRunning(ctx)
	_ = WaitReady(ctx)
	already := make(map[string]bool)
	for _, r := range RunningInstances(ctx) {
		already[r] = true
	}
	for _, name := range names {
		if !already[name] {
			_, _ = runCmd(ctx, nil, "incus", "start", name)
		}
	}
	nowRunning := make(map[string]bool)
	for _, r := range RunningInstances(ctx) {
		nowRunning[r] = true
	}
	var remaining []string
	for _, name := range names {
		if !nowRunning[name] {
			remaining = append(remaining, name)
		}
	}
	return remaining
}

func StatusSummary(ctx context.Context) string {
	var sb strings.Builder
	ver, err := runCmd(ctx, nil, "incus", "version")
	if err != nil {
		ver = "not installed"
	}
	svc, err := runCmd(ctx, nil, "systemctl", "is-active", "incus.service")
	if err != nil {
		svc = "inactive"
	}
	addr, _ := runCmd(ctx, nil, "incus", "config", "get", "core.https_address")
	if addr == "" {
		addr = "disabled"
	}
	fw := "inactive"
	if _, err := runCmd(ctx, nil, "nft", "list", "table", "inet", NftTableName); err == nil {
		fw = "active (incusbr* isolated from host)"
	}
	sb.WriteString(fmt.Sprintf("Incus Version:   %s\n", ver))
	sb.WriteString(fmt.Sprintf("Incus Service:   %s\n", svc))
	sb.WriteString(fmt.Sprintf("Incus Web UI:    %s\n", addr))
	sb.WriteString(fmt.Sprintf("Host Firewall:   %s\n", fw))

	ipFwd, _ := runCmd(ctx, nil, "sysctl", "-n", "net.ipv4.ip_forward")
	ip6Fwd, _ := runCmd(ctx, nil, "sysctl", "-n", "net.ipv6.conf.all.forwarding")
	sb.WriteString(fmt.Sprintf("IP Forwarding:   v4=%s v6=%s\n", ipFwd, ip6Fwd))

	for _, br := range ActiveManagedBridges(ctx) {
		dnsOut, dnsErr := runCmd(ctx, nil, "pgrep", "-af", "dnsmasq.*"+br)
		dnsState := "not running"
		if dnsErr == nil && dnsOut != "" {
			dnsState = "running"
		}
		leasesOut, _ := runCmd(ctx, nil, "incus", "network", "list-leases", br, "--format=csv")
		leaseCount := 0
		for _, l := range strings.Split(strings.TrimSpace(leasesOut), "\n") {
			if strings.TrimSpace(l) != "" {
				leaseCount++
			}
		}
		sb.WriteString(fmt.Sprintf("Bridge %-8s: dnsmasq=%s, leases=%d\n", br, dnsState, leaseCount))
	}

	if iptIn, err := runCmd(ctx, nil, "iptables", "-S", "INPUT"); err == nil {
		if _, _, reason := InputNeedsFix(iptIn, "incusbr0", "udp", "67"); reason != "" {
			sb.WriteString("iptables INPUT:  BLOCKED (" + reason + ")\n")
		} else {
			sb.WriteString("iptables INPUT:  OK\n")
		}
	}
	if iptFwd, err := runCmd(ctx, nil, "iptables", "-S", "FORWARD"); err == nil {
		needIn, needOut, reason := ForwardNeedsFix(iptFwd, "incusbr0")
		if needIn || needOut {
			sb.WriteString("iptables FWD:    BLOCKED (" + reason + ")\n")
		} else {
			sb.WriteString("iptables FWD:    OK\n")
		}
	}
	return sb.String()
}

// ParseManagedBridges parses `incus network list --format=csv` and returns
// active managed bridges (USED BY > 0 or incusbr0), ignoring unused bridges.
func ParseManagedBridges(csvOut string) []string {
	var bridges []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(csvOut), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, ",")
		if len(cols) < 8 {
			continue
		}
		name := strings.TrimSpace(cols[0])
		netType := strings.TrimSpace(cols[1])
		managed := strings.TrimSpace(cols[2])
		usedBy := strings.TrimSpace(cols[6])
		state := strings.TrimSpace(cols[7])

		if netType != "bridge" || !strings.EqualFold(managed, "YES") || !strings.EqualFold(state, "CREATED") {
			continue
		}
		if usedBy == "0" && name != "incusbr0" {
			continue
		}
		if !seen[name] {
			seen[name] = true
			bridges = append(bridges, name)
		}
	}
	if len(bridges) == 0 {
		return []string{"incusbr0"}
	}
	return bridges
}

func ActiveManagedBridges(ctx context.Context) []string {
	out, err := runCmd(ctx, nil, "incus", "network", "list", "--format=csv")
	if err != nil {
		return []string{"incusbr0"}
	}
	return ParseManagedBridges(out)
}

// ForwardNeedsFix inspects `iptables -S FORWARD` output and determines whether
// `-i <iface> -j ACCEPT` or `-o <iface> -j ACCEPT` is missing or placed after
// a blocking REJECT/DROP rule (or when policy is DROP).
func ForwardNeedsFix(rulesOutput, iface string) (needIn bool, needOut bool, reason string) {
	lines := strings.Split(strings.TrimSpace(rulesOutput), "\n")
	policyDrop := false
	blockIdx := -1
	inIdx := -1
	outIdx := -1

	inToken := "-i " + iface + " "
	outToken := "-o " + iface + " "

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "-P FORWARD DROP" {
			policyDrop = true
			continue
		}
		if !strings.HasPrefix(line, "-A FORWARD ") {
			continue
		}
		if strings.HasSuffix(line, " -j ACCEPT") {
			if strings.Contains(line, inToken) && inIdx == -1 {
				inIdx = i
			}
			if strings.Contains(line, outToken) && outIdx == -1 {
				outIdx = i
			}
			continue
		}
		if (strings.Contains(line, " -j REJECT") || strings.Contains(line, " -j DROP")) &&
			!strings.Contains(line, " -i ") && !strings.Contains(line, " -o ") && blockIdx == -1 {
			blockIdx = i
		}
	}

	if !policyDrop && blockIdx == -1 {
		return false, false, ""
	}

	if blockIdx != -1 {
		needIn = inIdx == -1 || inIdx > blockIdx
		needOut = outIdx == -1 || outIdx > blockIdx
		if needIn || needOut {
			return needIn, needOut, "blocking REJECT/DROP rule detected before bridge rule"
		}
		return false, false, ""
	}

	needIn = inIdx == -1
	needOut = outIdx == -1
	if needIn || needOut {
		return needIn, needOut, "FORWARD policy DROP without bridge ACCEPT rule"
	}
	return false, false, ""
}

// InputNeedsFix checks if `iptables -S INPUT` has a catch-all REJECT/DROP (or policy DROP)
// blocking DHCP/DNS traffic from `iface` on `proto`/`dport`.
func InputNeedsFix(rulesOutput, iface, proto, dport string) (need bool, idx int, reason string) {
	lines := strings.Split(strings.TrimSpace(rulesOutput), "\n")
	policyDrop := false
	blockIdx := -1
	acceptIdx := -1

	inToken := "-i " + iface + " "
	protoToken := "-p " + proto + " "
	dportToken := "--dport " + dport + " "

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "-P INPUT DROP" {
			policyDrop = true
			continue
		}
		if !strings.HasPrefix(line, "-A INPUT ") {
			continue
		}
		if strings.HasSuffix(line, " -j ACCEPT") {
			if strings.Contains(line, inToken) && strings.Contains(line, protoToken) && strings.Contains(line, dportToken) && acceptIdx == -1 {
				acceptIdx = i
			}
			continue
		}
		if (strings.Contains(line, " -j REJECT") || strings.Contains(line, " -j DROP")) &&
			!strings.Contains(line, " -i ") && !strings.Contains(line, " -o ") && blockIdx == -1 {
			blockIdx = i
		}
	}

	if !policyDrop && blockIdx == -1 {
		return false, -1, ""
	}
	if blockIdx != -1 {
		if acceptIdx == -1 || acceptIdx > blockIdx {
			return true, blockIdx, "blocking REJECT/DROP rule in INPUT before DHCP/DNS rule"
		}
		return false, -1, ""
	}
	if acceptIdx == -1 {
		return true, -1, "INPUT policy DROP without bridge DHCP/DNS rule"
	}
	return false, -1, ""
}

// EnsureForwardingAllowed checks iptables and ip6tables INPUT (DHCP/DNS) and FORWARD
// chains and, only if a blocking REJECT/DROP or DROP policy is present, inserts ACCEPT
// rules for active Incus bridges at position 1.
func EnsureForwardingAllowed(ctx context.Context) []string {
	bridges := ActiveManagedBridges(ctx)
	var actions []string

	type inputRule struct {
		proto string
		dport string
	}
	v4InputRules := []inputRule{
		{proto: "udp", dport: "67"},
		{proto: "udp", dport: "53"},
		{proto: "tcp", dport: "53"},
	}
	v6InputRules := []inputRule{
		{proto: "udp", dport: "547"},
		{proto: "udp", dport: "53"},
		{proto: "tcp", dport: "53"},
	}

	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}

		if inOut, err := runCmd(ctx, nil, tool, "-S", "INPUT"); err == nil {
			rulesToCheck := v4InputRules
			if tool == "ip6tables" {
				rulesToCheck = v6InputRules
			}
			for _, iface := range bridges {
				for _, ir := range rulesToCheck {
					need, _, reason := InputNeedsFix(inOut, iface, ir.proto, ir.dport)
					if !need {
						continue
					}
					if _, err := runCmd(ctx, nil, tool, "-C", "INPUT", "-i", iface, "-p", ir.proto, "--dport", ir.dport, "-j", "ACCEPT"); err == nil {
						_, _ = runCmd(ctx, nil, tool, "-D", "INPUT", "-i", iface, "-p", ir.proto, "--dport", ir.dport, "-j", "ACCEPT")
					}
					if _, err := runCmd(ctx, nil, tool, "-I", "INPUT", "1", "-i", iface, "-p", ir.proto, "--dport", ir.dport, "-j", "ACCEPT"); err == nil {
						actions = append(actions, fmt.Sprintf("%s INPUT (-i %s %s/%s) repaired: %s", tool, iface, ir.proto, ir.dport, reason))
					}
				}
			}
		}

		out, err := runCmd(ctx, nil, tool, "-S", "FORWARD")
		if err != nil {
			continue
		}
		for _, iface := range bridges {
			needIn, needOut, reason := ForwardNeedsFix(out, iface)
			if !needIn && !needOut {
				continue
			}
			// Insert -o first at pos 1, then -i at pos 1 so final order is: -i (1), -o (2)
			if needOut {
				if _, err := runCmd(ctx, nil, tool, "-C", "FORWARD", "-o", iface, "-j", "ACCEPT"); err == nil {
					_, _ = runCmd(ctx, nil, tool, "-D", "FORWARD", "-o", iface, "-j", "ACCEPT")
				}
				if _, err := runCmd(ctx, nil, tool, "-I", "FORWARD", "1", "-o", iface, "-j", "ACCEPT"); err == nil {
					actions = append(actions, fmt.Sprintf("%s FORWARD (-o %s) repaired: %s", tool, iface, reason))
				}
			}
			if needIn {
				if _, err := runCmd(ctx, nil, tool, "-C", "FORWARD", "-i", iface, "-j", "ACCEPT"); err == nil {
					_, _ = runCmd(ctx, nil, tool, "-D", "FORWARD", "-i", iface, "-j", "ACCEPT")
				}
				if _, err := runCmd(ctx, nil, tool, "-I", "FORWARD", "1", "-i", iface, "-j", "ACCEPT"); err == nil {
					actions = append(actions, fmt.Sprintf("%s FORWARD (-i %s) repaired: %s", tool, iface, reason))
				}
			}
		}
	}
	return actions
}

// CreatePhysicalProfile creates an optional `macvlan-public` Incus profile
// attached to the specified (or default-route) physical NIC without modifying `default`.
func CreatePhysicalProfile(ctx context.Context, iface string) (string, error) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		routeOut, rErr := runCmd(ctx, nil, "ip", "route", "show", "default")
		if rErr == nil {
			fields := strings.Fields(routeOut)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "dev" {
					iface = fields[i+1]
					break
				}
			}
		}
	}
	if iface == "" {
		return "", fmt.Errorf("could not detect default physical interface; pass it explicitly: incus-host net-physical <iface>")
	}

	const prof = "macvlan-public"
	_, _ = runCmd(ctx, nil, "incus", "profile", "create", prof)
	if out, err := runCmd(ctx, nil, "incus", "profile", "device", "add", prof, "eth0", "nic", "nictype=macvlan", "parent="+iface); err != nil {
		if !strings.Contains(out, "already exists") {
			return iface, fmt.Errorf("failed to attach macvlan device: %w (%s)", err, out)
		}
	}
	return iface, nil
}
