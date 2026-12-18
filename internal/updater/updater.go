package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
)

// DetectTimezone determines the local IANA timezone by physical region (IP geolocation)
// first, so an incorrect host/container clock timezone does not skew nighttime schedules.
// Falls back to /etc/timezone or time.Local when offline.
func DetectTimezone(ctx context.Context) (*time.Location, string) {
	if geoTZ := detectTimezoneByIP(ctx); geoTZ != "" {
		if loc, err := time.LoadLocation(geoTZ); err == nil {
			return loc, geoTZ
		}
	}

	if sysTZ := readSystemTimezone(); sysTZ != "" && !isUTC(sysTZ) {
		if loc, err := time.LoadLocation(sysTZ); err == nil {
			return loc, sysTZ
		}
	}

	loc := time.Local
	name := loc.String()
	if name == "" {
		name = "UTC"
	}
	return loc, name
}

func isUTC(tz string) bool {
	u := strings.ToUpper(strings.TrimSpace(tz))
	return u == "UTC" || u == "ETC/UTC" || u == "GMT" || u == "LOCAL"
}

func readSystemTimezone() string {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		tz := strings.TrimSpace(string(data))
		if tz != "" {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if idx := strings.Index(target, "zoneinfo/"); idx != -1 {
			return strings.TrimSpace(target[idx+len("zoneinfo/"):])
		}
	}
	return ""
}

func detectTimezoneByIP(ctx context.Context) string {
	client := &http.Client{Timeout: 5 * time.Second}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipapi.co/timezone/", nil)
	if err == nil {
		req.Header.Set("User-Agent", "sistem-agent/1.0")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
				tz := strings.TrimSpace(string(body))
				if tz != "" && !strings.Contains(tz, " ") && !strings.Contains(tz, "{") {
					return tz
				}
			}
		}
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://worldtimeapi.org/api/ip", nil)
	if err == nil {
		req2.Header.Set("User-Agent", "sistem-agent/1.0")
		if resp, err := client.Do(req2); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var payload struct {
					Timezone string `json:"timezone"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload) == nil && payload.Timezone != "" {
					return payload.Timezone
				}
			}
		}
	}

	return ""
}

// NightlySlotOffset returns a deterministic offset between 0 and 150 minutes
// (02:00 to 04:30 local time) based on machineID.
func NightlySlotOffset(machineID string) time.Duration {
	sum := sha256.Sum256([]byte(machineID))
	val := binary.BigEndian.Uint32(sum[:4])
	mins := int(val % 150)
	secs := int((val >> 8) % 60)
	return time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second
}

// NextUpdateAt computes the next scheduled nighttime update timestamp in loc.
func NextUpdateAt(now time.Time, loc *time.Location, machineID string) time.Time {
	localNow := now.In(loc)
	offset := NightlySlotOffset(machineID)
	todaySlot := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 2, 0, 0, 0, loc).Add(offset)
	if !localNow.Before(todaySlot) {
		return todaySlot.Add(24 * time.Hour)
	}
	return todaySlot
}

// NextSaturdayUpdateAt returns the next Saturday nighttime slot using the same
// hour/minute as baseSlot.
func NextSaturdayUpdateAt(now time.Time, loc *time.Location, baseSlot time.Time) time.Time {
	localNow := now.In(loc)
	localBase := baseSlot.In(loc)
	daysUntilSat := (int(time.Saturday) - int(localNow.Weekday()) + 7) % 7
	candidate := time.Date(
		localNow.Year(), localNow.Month(), localNow.Day(),
		localBase.Hour(), localBase.Minute(), localBase.Second(), 0, loc,
	).AddDate(0, 0, daysUntilSat)
	if !localNow.Before(candidate) {
		candidate = candidate.AddDate(0, 0, 7)
	}
	return candidate
}

// IsSaturdayNight returns true if now in loc is Saturday during the early morning
// maintenance window (00:00–06:00).
func IsSaturdayNight(now time.Time, loc *time.Location) bool {
	l := now.In(loc)
	return l.Weekday() == time.Saturday && l.Hour() < 6
}

// RebootRequiredNow checks if /var/run/reboot-required exists on the host.
func RebootRequiredNow() bool {
	_, err := os.Stat("/var/run/reboot-required")
	return err == nil
}

var rebootPackagePrefixes = []string{
	"linux-image",
	"linux-headers",
	"linux-modules",
	"systemd",
	"libc6",
	"dbus",
	"udev",
	"initramfs-tools",
}

func isRebootPackage(line string) bool {
	lower := strings.ToLower(line)
	for _, p := range rebootPackagePrefixes {
		if strings.Contains(lower, " "+p) {
			return true
		}
	}
	return false
}

func runCmdWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	return cmd.CombinedOutput()
}

func aptUpdateWithRetry(ctx context.Context, env []string) error {
	var lastOut []byte
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		lastOut, lastErr = runCmdWithEnv(ctx, env, "apt-get", "-o", "DPkg::Lock::Timeout=120", "update", "-qq")
		if lastErr == nil {
			return nil
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(15 * time.Second):
			}
		}
	}
	return fmt.Errorf("apt-get update failed: %w (%s)", lastErr, strings.TrimSpace(string(lastOut)))
}

func repairPackageState(ctx context.Context, env []string) {
	// Idempotent self-healing if a previous dpkg/apt run was interrupted
	_, _ = runCmdWithEnv(ctx, env, "dpkg", "--configure", "-a", "--force-confdef", "--force-confold")
	_, _ = runCmdWithEnv(ctx, env,
		"apt-get", "-y", "-f", "install",
		"-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	)
}

// CheckPendingDetails runs apt-get update and simulates dist-upgrade to count
// total pending packages and whether any require a reboot.
func CheckPendingDetails(ctx context.Context) (pending int, needsReboot bool, err error) {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if err := aptUpdateWithRetry(ctx, env); err != nil {
		return 0, false, err
	}

	out, err := runCmdWithEnv(ctx, env, "apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
	if err != nil {
		return 0, false, fmt.Errorf("apt-get simulate failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	needsReboot = RebootRequiredNow()
	for _, line := range bytes.Split(out, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("Inst ")) {
			pending++
			if isRebootPackage(string(line)) {
				needsReboot = true
			}
		}
	}
	return pending, needsReboot, nil
}

// CheckPendingUpdates keeps compatibility with callers needing only package count.
func CheckPendingUpdates(ctx context.Context) (int, error) {
	count, _, err := CheckPendingDetails(ctx)
	return count, err
}

// RunUnattendedUpgrade performs a self-healing, non-interactive APT upgrade.
// When isSaturday is false and reboot-triggering packages are pending, it uses
// safe `upgrade` and reserves full dist-upgrade + reboot for Saturday early morning.
func RunUnattendedUpgrade(ctx context.Context, isSaturday bool, autoReboot bool, preReboot func()) (rebooted bool, err error) {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	repairPackageState(ctx, env)

	if err := aptUpdateWithRetry(ctx, env); err != nil {
		return false, err
	}

	upgradeCmd := "dist-upgrade"
	if !isSaturday {
		_, needsReboot, chkErr := CheckPendingDetails(ctx)
		if chkErr == nil && needsReboot {
			upgradeCmd = "upgrade"
		}
	}

	steps := [][]string{
		{
			"apt-get", "-y",
			"-o", "DPkg::Lock::Timeout=120",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			upgradeCmd,
		},
		{"apt-get", "-y", "-o", "DPkg::Lock::Timeout=120", "autoremove"},
		{"apt-get", "-y", "-o", "DPkg::Lock::Timeout=120", "autoclean"},
	}

	for _, args := range steps {
		if out, err := runCmdWithEnv(ctx, env, args[0], args[1:]...); err != nil {
			return false, fmt.Errorf("%s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}

	if isSaturday && autoReboot && RebootRequiredNow() {
		lockFile, lockErr := os.OpenFile("/run/sistem-agent-reboot.lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if lockErr != nil {
			// Another reboot sequence is already in progress
			return false, nil
		}
		_ = lockFile.Close()
		if preReboot != nil {
			preReboot()
		}
		cmd := exec.CommandContext(ctx, "systemctl", "reboot")
		if err := cmd.Start(); err == nil {
			return true, nil
		}
		_ = os.Remove("/run/sistem-agent-reboot.lock")
	}
	return false, nil
}

var validUrgentPkgRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// ApplyUrgentPackages validates package names, verifies an APT upgrade candidate
// exists (without triggering a reboot), and upgrades them immediately.
func ApplyUrgentPackages(ctx context.Context, pkgs []string) (upgraded []string, err error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	repairPackageState(ctx, env)
	if err := aptUpdateWithRetry(ctx, env); err != nil {
		return nil, err
	}

	var toInstall []string
	for _, p := range pkgs {
		if len(toInstall) >= 10 {
			break
		}
		if !validUrgentPkgRe.MatchString(p) {
			continue
		}
		out, simErr := runCmdWithEnv(ctx, env, "apt-get", "-s", "-o", "Debug::NoLocking=true", "install", "--only-upgrade", p)
		if simErr != nil {
			continue
		}
		hasCandidate := false
		needsReboot := false
		for _, line := range bytes.Split(out, []byte("\n")) {
			if bytes.HasPrefix(line, []byte("Inst ")) {
				hasCandidate = true
				if isRebootPackage(string(line)) {
					needsReboot = true
				}
			}
		}
		if hasCandidate && !needsReboot {
			toInstall = append(toInstall, p)
		}
	}

	if len(toInstall) == 0 {
		return nil, nil
	}

	args := []string{
		"-y",
		"-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"install", "--only-upgrade",
	}
	args = append(args, toInstall...)
	if out, err := runCmdWithEnv(ctx, env, "apt-get", args...); err != nil {
		return nil, fmt.Errorf("urgent upgrade failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return toInstall, nil
}
