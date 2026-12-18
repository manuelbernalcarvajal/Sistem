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
	return sb.String()
}
