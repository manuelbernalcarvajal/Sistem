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

// CheckPendingDetails runs apt-get update and simulates dist-upgrade to count
// total pending packages and whether any require a reboot.
func CheckPendingDetails(ctx context.Context) (pending int, needsReboot bool, err error) {
	updCmd := exec.CommandContext(ctx, "apt-get", "update", "-qq")
	updCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := updCmd.CombinedOutput(); err != nil {
		return 0, false, fmt.Errorf("apt-get update failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	simCmd := exec.CommandContext(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
	simCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := simCmd.CombinedOutput()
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

// RunUnattendedUpgrade performs a non-interactive APT upgrade.
// When isSaturday is false and reboot-triggering packages are pending, it uses
// safe `upgrade` (without kernel/new-dependency dist-upgrade) or skips rebooting,
// reserving full dist-upgrade + reboot for Saturday early morning.
func RunUnattendedUpgrade(ctx context.Context, isSaturday bool, autoReboot bool) (rebooted bool, err error) {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	upgradeCmd := "dist-upgrade"
	if !isSaturday {
		_, needsReboot, chkErr := CheckPendingDetails(ctx)
		if chkErr == nil && needsReboot {
			// On non-Saturdays, only apply non-rebooting safe upgrades
			upgradeCmd = "upgrade"
		}
	}

	steps := [][]string{
		{"apt-get", "update", "-qq"},
		{
			"apt-get", "-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			upgradeCmd,
		},
		{"apt-get", "-y", "autoremove"},
	}

	for _, args := range steps {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return false, fmt.Errorf("%s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}

	if isSaturday && autoReboot && RebootRequiredNow() {
		cmd := exec.CommandContext(ctx, "systemctl", "reboot")
		if err := cmd.Start(); err == nil {
			return true, nil
		}
	}
	return false, nil
}
