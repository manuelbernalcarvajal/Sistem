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

// DetectTimezone determines the local IANA timezone.
// If the system is configured to a non-UTC timezone, it uses it.
// If the system is on UTC/Local (common in fresh Incus containers), it queries IP geolocation
// and falls back to time.Local if offline.
func DetectTimezone(ctx context.Context) (*time.Location, string) {
	if sysTZ := readSystemTimezone(); sysTZ != "" && !isUTC(sysTZ) {
		if loc, err := time.LoadLocation(sysTZ); err == nil {
			return loc, sysTZ
		}
	}

	// Try IP-based timezone detection
	if geoTZ := detectTimezoneByIP(ctx); geoTZ != "" {
		if loc, err := time.LoadLocation(geoTZ); err == nil {
			return loc, geoTZ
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

	// Primary: ipapi.co plain text timezone endpoint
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

	// Fallback: worldtimeapi.org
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
// (02:00 to 04:30 local time) based on machineID so containers on the same host
// don't all upgrade at the exact same second.
func NightlySlotOffset(machineID string) time.Duration {
	sum := sha256.Sum256([]byte(machineID))
	val := binary.BigEndian.Uint32(sum[:4])
	mins := int(val % 150) // 02:00 .. 04:29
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

// CheckPendingUpdates runs apt-get update and simulates dist-upgrade to count pending packages.
func CheckPendingUpdates(ctx context.Context) (int, error) {
	updCmd := exec.CommandContext(ctx, "apt-get", "update", "-qq")
	updCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := updCmd.CombinedOutput(); err != nil {
		return 0, fmt.Errorf("apt-get update failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	simCmd := exec.CommandContext(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
	simCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := simCmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("apt-get simulate failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	count := 0
	for _, line := range bytes.Split(out, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("Inst ")) {
			count++
		}
	}
	return count, nil
}

// RunUnattendedUpgrade performs a full non-interactive apt-get dist-upgrade
// (including self-updating sistem-agent / sistem-panel if a new .deb is available).
func RunUnattendedUpgrade(ctx context.Context) error {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	steps := [][]string{
		{"apt-get", "update", "-qq"},
		{
			"apt-get", "-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"dist-upgrade",
		},
		{"apt-get", "-y", "autoremove"},
	}

	for _, args := range steps {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
