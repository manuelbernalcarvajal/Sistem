package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/incushost"
	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
	"github.com/manuelbernalcarvajal/Sistem/internal/security"
	"github.com/manuelbernalcarvajal/Sistem/internal/telemetry"
	"github.com/manuelbernalcarvajal/Sistem/internal/updater"
)

var Version = "0.1.0-dev"

const (
	defaultConfigPath = "/etc/sistem/agent.json"
	defaultStatePath  = "/var/lib/sistem-agent/state.json"
)

type AgentConfig struct {
	PanelDomain       string `json:"panel_domain"`
	APIDomain         string `json:"api_domain"`
	Token             string `json:"token"`
	DisableAutoReboot bool   `json:"disable_auto_reboot,omitempty"`
	IncusHost         bool   `json:"incus_host,omitempty"`
}

type AgentState struct {
	LastUpdateAt     *time.Time `json:"last_update_at,omitempty"`
	LastUpdateStatus string     `json:"last_update_status,omitempty"`
	PendingUpdates   int        `json:"pending_updates"`
	NeedsReboot      bool       `json:"needs_reboot,omitempty"`
	LastCheckAt      *time.Time `json:"last_check_at,omitempty"`
	LastReportSentAt *time.Time `json:"last_report_sent_at,omitempty"`
	ResumeInstances  []string   `json:"resume_instances,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		runDaemon()
		return
	}

	switch os.Args[1] {
	case "daemon":
		runDaemon()
	case "link":
		cmdLink(os.Args[2:])
	case "unlink":
		cmdUnlink()
	case "auto-reboot":
		cmdAutoReboot(os.Args[2:])
	case "incus-host":
		cmdIncusHost(os.Args[2:])
	case "status":
		cmdStatus()
	case "update-now":
		cmdUpdateNow()
	case "version", "-v", "--version":
		fmt.Printf("sistem-agent %s\n", Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`sistem-agent - Automated nighttime updater & telemetry client

Usage:
  sistem-agent daemon                                      Run background service
  sistem-agent link --domain <domain> --token <token>      Link this node to sistem-panel
                    [--api <api.domain>]
  sistem-agent unlink                                      Remove panel link configuration
  sistem-agent auto-reboot <enable|disable|status>         Toggle automatic Saturday reboots
  sistem-agent incus-host <enable|disable|status|repair|net-physical>
                                                           Manage Incus hypervisor & network repair
  sistem-agent status                                      Show timezone, schedule & link status
  sistem-agent update-now                                  Run unattended APT upgrade now
  sistem-agent version                                     Print version`)
}

func cmdAutoReboot(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sistem-agent auto-reboot <enable|disable|status>")
		os.Exit(1)
	}
	cfg, _ := loadConfig()
	switch args[0] {
	case "enable":
		cfg.DisableAutoReboot = false
		if err := saveJSONFile(defaultConfigPath, cfg, 0600); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultConfigPath, err)
		}
		fmt.Println("Automatic Saturday reboots: enabled")
	case "disable":
		cfg.DisableAutoReboot = true
		if err := saveJSONFile(defaultConfigPath, cfg, 0600); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultConfigPath, err)
		}
		fmt.Println("Automatic Saturday reboots: disabled (updates needing reboot will still be notified)")
	case "status":
		if cfg.DisableAutoReboot {
			fmt.Println("Automatic Saturday reboots: disabled")
		} else {
			fmt.Println("Automatic Saturday reboots: enabled")
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func cmdIncusHost(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sistem-agent incus-host <enable|disable|status>")
		os.Exit(1)
	}
	cfg, _ := loadConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	switch args[0] {
	case "enable":
		fmt.Println("Configuring full Incus hypervisor mode (Web UI, KVM/UEFI/TPM, storage tools, sysctl, isolated nftables)...")
		if err := incushost.Enable(ctx); err != nil {
			log.Fatalf("Failed to enable incus-host mode: %v", err)
		}
		cfg.IncusHost = true
		if err := saveJSONFile(defaultConfigPath, cfg, 0600); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultConfigPath, err)
		}
		fmt.Println("Incus host mode enabled successfully.")
		fmt.Print(incushost.StatusSummary(ctx))
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "restart", "sistem-agent").Run()
		}

	case "disable":
		if err := incushost.Disable(ctx); err != nil {
			log.Printf("Warning removing firewall rules: %v", err)
		}
		cfg.IncusHost = false
		if err := saveJSONFile(defaultConfigPath, cfg, 0600); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultConfigPath, err)
		}
		fmt.Println("Incus host mode disabled (isolated firewall table removed).")

	case "status":
		if cfg.IncusHost {
			fmt.Println("Incus Host Mode: enabled")
		} else {
			fmt.Println("Incus Host Mode: disabled")
		}
		fmt.Print(incushost.StatusSummary(ctx))

	case "repair":
		if err := incushost.ApplyFirewall(ctx); err != nil {
			log.Printf("Firewall warning: %v", err)
		}
		actions := incushost.EnsureForwardingAllowed(ctx)
		if len(actions) == 0 {
			fmt.Println("Incus INPUT/FORWARD rules OK (no blocking REJECT/DROP rules found).")
		} else {
			for _, a := range actions {
				fmt.Println(a)
			}
		}
		fmt.Print(incushost.StatusSummary(ctx))

	case "net-physical":
		iface := ""
		if len(args) > 1 {
			iface = args[1]
		}
		usedIface, err := incushost.CreatePhysicalProfile(ctx, iface)
		if err != nil {
			log.Fatalf("Failed to create physical macvlan profile: %v", err)
		}
		fmt.Printf("Optional profile 'macvlan-public' created on interface %s.\n", usedIface)
		fmt.Println("NOTE: On VPS/Oracle Cloud, your provider may require allowed MAC/IP addresses for macvlan.")
		fmt.Println("Usage: incus launch images:debian/12 mi-vm --profile default --profile macvlan-public")

	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func cmdLink(args []string) {
	fs := flag.NewFlagSet("link", flag.ExitOnError)
	domain := fs.String("domain", "", "Base domain of the panel (e.g. status.example.com)")
	apiDomain := fs.String("api", "", "API domain (defaults to <domain>)")
	token := fs.String("token", "", "Initialization token generated by sistem-panel")
	_ = fs.Parse(args)

	if strings.TrimSpace(*domain) == "" || strings.TrimSpace(*token) == "" {
		fmt.Fprintln(os.Stderr, "Error: --domain and --token are required")
		os.Exit(1)
	}

	base := strings.TrimPrefix(strings.TrimSpace(*domain), "https://")
	base = strings.TrimPrefix(base, "http://")
	base = strings.TrimSuffix(base, "/")

	apiHost := strings.TrimSpace(*apiDomain)
	if apiHost == "" {
		apiHost = base
	} else {
		apiHost = strings.TrimPrefix(apiHost, "https://")
		apiHost = strings.TrimPrefix(apiHost, "http://")
		apiHost = strings.TrimSuffix(apiHost, "/")
	}

	if _, _, err := security.ParseToken(*token); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	existingCfg, _ := loadConfig()
	cfg := AgentConfig{
		PanelDomain:       base,
		APIDomain:         apiHost,
		Token:             strings.TrimSpace(*token),
		DisableAutoReboot: existingCfg.DisableAutoReboot,
		IncusHost:         existingCfg.IncusHost,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	loc, tzName := updater.DetectTimezone(ctx)
	metrics := telemetry.Collect()
	nextUpd := updater.NextUpdateAt(time.Now(), loc, metrics.MachineID)
	st := loadState()

	report := buildReport(metrics, tzName, loc, nextUpd, st, !cfg.DisableAutoReboot, false, nil)
	fmt.Printf("Verifying HTTPS connection to https://%s/api-v1/report ...\n", cfg.APIDomain)
	if _, err := sendReport(ctx, cfg, report); err != nil {
		fmt.Fprintf(os.Stderr, "Verification failed: %v\n", err)
		os.Exit(1)
	}

	now := time.Now().UTC()
	st.LastReportSentAt = &now
	_ = saveJSONFile(defaultStatePath, st, 0644)

	if err := saveJSONFile(defaultConfigPath, cfg, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to save config to %s: %v\n", defaultConfigPath, err)
		os.Exit(1)
	}

	fmt.Printf("Successfully linked to panel %s (API: %s)\n", cfg.PanelDomain, cfg.APIDomain)
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "restart", "sistem-agent").Run()
	}
}

func cmdUnlink() {
	if err := os.Remove(defaultConfigPath); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "Failed to remove %s: %v\n", defaultConfigPath, err)
		os.Exit(1)
	}
	fmt.Println("Node unlinked from panel.")
}

func cmdStatus() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cfg, cfgErr := loadConfig()
	if cfgErr != nil && os.IsPermission(cfgErr) {
		fmt.Fprintln(os.Stderr, "Error: permission denied reading agent configuration. Run with sudo: sudo sistem-agent status")
		os.Exit(1)
	}
	if _, stErr := os.Stat(defaultStatePath); stErr != nil && os.IsPermission(stErr) {
		fmt.Fprintln(os.Stderr, "Error: permission denied reading agent state. Run with sudo: sudo sistem-agent status")
		os.Exit(1)
	}

	loc, tzName := updater.DetectTimezone(ctx)
	m := telemetry.Collect()
	nextUpd := updater.NextUpdateAt(time.Now(), loc, m.MachineID)
	st := loadState()

	fmt.Printf("Version:         %s\n", Version)
	fmt.Printf("Hostname:        %s (%s)\n", m.Hostname, m.MachineID)
	fmt.Printf("Timezone:        %s\n", tzName)
	fmt.Printf("Next Update:     %s\n", nextUpd.Format(time.RFC3339))
	fmt.Printf("Pending Updates: %d (reboot needed: %v)\n", st.PendingUpdates, st.NeedsReboot || updater.RebootRequiredNow())
	fmt.Printf("Auto Reboot:     %v\n", !cfg.DisableAutoReboot)
	if st.LastUpdateAt != nil {
		fmt.Printf("Last Update:     %s (%s)\n", st.LastUpdateAt.Format(time.RFC3339), st.LastUpdateStatus)
	} else {
		fmt.Printf("Last Update:     never\n")
	}

	if cfgErr != nil || cfg.Token == "" {
		fmt.Printf("Panel Link:      not linked\n")
	} else {
		fmt.Printf("Panel Link:      %s (API: %s)\n", cfg.PanelDomain, cfg.APIDomain)
	}
}

func cmdUpdateNow() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	cfg, _ := loadConfig()
	log.Println("Checking for pending updates...")
	pending, needsReboot, err := updater.CheckPendingDetails(ctx)
	if err != nil {
		log.Fatalf("Update check failed: %v", err)
	}
	log.Printf("Pending packages: %d (needs reboot: %v)", pending, needsReboot)

	st := loadState()
	now := time.Now().UTC()
	st.LastCheckAt = &now
	st.PendingUpdates = pending
	st.NeedsReboot = needsReboot

	if pending > 0 {
		log.Println("Running unattended upgrade...")
		var preReboot func()
		if cfg.IncusHost {
			preReboot = func() {
				log.Println("Incus host mode: gracefully stopping running instances before reboot...")
				st.ResumeInstances = incushost.RunningInstances(ctx)
				_ = saveJSONFile(defaultStatePath, st, 0644)
				incushost.GracefulShutdownAll(ctx)
			}
		}
		if _, err := updater.RunUnattendedUpgrade(ctx, true, !cfg.DisableAutoReboot, preReboot); err != nil {
			st.LastUpdateAt = &now
			st.LastUpdateStatus = "error: " + err.Error()
			_ = saveJSONFile(defaultStatePath, st, 0644)
			log.Fatalf("Upgrade failed: %v", err)
		}
		if cfg.IncusHost {
			_ = incushost.EnsureRunning(ctx)
			_ = incushost.WaitReady(ctx)
		}
		st.LastUpdateAt = &now
		st.LastUpdateStatus = fmt.Sprintf("ok (%d packages)", pending)
		st.PendingUpdates = 0
		st.NeedsReboot = updater.RebootRequiredNow()
		log.Println("Upgrade completed successfully.")
		if cfg.Token != "" {
			NewInventorySyncer().SyncIfChanged(ctx, cfg)
		}
	} else {
		log.Println("System is already up to date.")
	}
	_ = saveJSONFile(defaultStatePath, st, 0644)
}

func runDaemon() {
	logCollector := NewLogCollector()
	log.SetOutput(io.MultiWriter(os.Stderr, logCollector))
	log.Printf("Starting sistem-agent %s", Version)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var mu sync.Mutex
	st := loadState()
	pendingBuf := NewPendingBuffer(defaultPendingPath)
	invSyncer := NewInventorySyncer()
	var updating bool
	var retryDeadline time.Time
	var retryAttempt int

	// If Incus host mode is enabled, ensure Incus is running and resume instances after a reboot
	if cfg, err := loadConfig(); err == nil && cfg.IncusHost {
		go func() {
			ictx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			if err := incushost.EnsureRunning(ictx); err != nil {
				log.Printf("Incus watchdog warning: %v", err)
			}
			mu.Lock()
			toResume := append([]string(nil), st.ResumeInstances...)
			mu.Unlock()
			if len(toResume) > 0 {
				log.Printf("Resuming %d Incus instances after host reboot...", len(toResume))
				remaining := incushost.EnsureInstancesStarted(ictx, toResume)
				mu.Lock()
				st.ResumeInstances = remaining
				_ = saveJSONFile(defaultStatePath, st, 0644)
				mu.Unlock()
			}
			for _, act := range incushost.EnsureForwardingAllowed(ictx) {
				log.Printf("WARN: %s", act)
			}
		}()
	}

	loc, tzName := updater.DetectTimezone(ctx)
	log.Printf("Detected physical timezone: %s", tzName)

	m := telemetry.Collect()
	nextUpdate := updater.NextUpdateAt(time.Now(), loc, m.MachineID)

	// Coordinate 30-min spacing with panel if linked
	if cfg, err := loadConfig(); err == nil && cfg.Token != "" {
		go func() {
			sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if assigned, ok := coordinateSchedule(sctx, cfg, nextUpdate, tzName); ok {
				mu.Lock()
				nextUpdate = assigned
				mu.Unlock()
				log.Printf("Coordinated update slot with panel: %s", assigned.Format(time.RFC3339))
			}
		}()
	}
	log.Printf("Next unattended update scheduled for: %s", nextUpdate.Format(time.RFC3339))

	// Check pending updates on startup in background
	go func() {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if count, needsReb, err := updater.CheckPendingDetails(cctx); err == nil {
			mu.Lock()
			now := time.Now().UTC()
			st.PendingUpdates = count
			st.NeedsReboot = needsReb
			st.LastCheckAt = &now
			_ = saveJSONFile(defaultStatePath, st, 0644)
			mu.Unlock()
			log.Printf("Initial update check: %d pending packages (reboot: %v)", count, needsReb)
		} else {
			log.Printf("Initial update check warning: %v", err)
		}
	}()

	reportTicker := time.NewTicker(1 * time.Minute)
	checkTicker := time.NewTicker(30 * time.Minute)
	tzTicker := time.NewTicker(6 * time.Hour)
	defer reportTicker.Stop()
	defer checkTicker.Stop()
	defer tzTicker.Stop()

	sendIfLinked := func() {
		cfg, err := loadConfig()
		if err != nil || cfg.Token == "" {
			return
		}
		metrics := telemetry.Collect()
		now := time.Now().UTC()

		mu.Lock()
		curState := st
		curTZ := tzName
		curLoc := loc
		curNext := nextUpdate
		curUpdating := updating
		var outage *protocol.OutageEvent
		if curState.LastReportSentAt != nil && now.Sub(*curState.LastReportSentAt) > 2*time.Minute {
			outage = &protocol.OutageEvent{
				StartedAt:   *curState.LastReportSentAt,
				EndedAt:     now,
				DurationSec: int64(now.Sub(*curState.LastReportSentAt).Seconds()),
			}
		}
		mu.Unlock()

		report := buildReport(metrics, curTZ, curLoc, curNext, curState, !cfg.DisableAutoReboot, curUpdating, outage)
		batchSamples := pendingBuf.PeekBatch(80)
		batchLogs := logCollector.CollectBatch(ctx)
		report.BufferedSamples = batchSamples
		report.Logs = batchLogs

		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		respBody, err := sendReport(rctx, cfg, report)
		if err != nil {
			log.Printf("Telemetry send error: %v", err)
			ramPct, cpuPct, diskPct := computeMetricPercentages(metrics)
			pendingBuf.AddSample(now, ramPct, cpuPct, diskPct)
			return
		}

		pendingBuf.AckBatch(len(batchSamples))
		logCollector.AckBatch(len(batchLogs))

		var repResp protocol.ReportResponse
		if json.Unmarshal(respBody, &repResp) == nil && len(repResp.UrgentPackages) > 0 {
			invSyncer.HandleUrgent(ctx, repResp.UrgentPackages, func(upgraded []string) {
				mu.Lock()
				t := time.Now().UTC()
				st.LastUpdateAt = &t
				st.LastUpdateStatus = "ok (urgente: " + strings.Join(upgraded, ", ") + ")"
				_ = saveJSONFile(defaultStatePath, st, 0644)
				mu.Unlock()
				invSyncer.SyncIfChanged(ctx, cfg)
			})
		}

		mu.Lock()
		st.LastReportSentAt = &now
		_ = saveJSONFile(defaultStatePath, st, 0644)
		mu.Unlock()
	}

	if cfg, err := loadConfig(); err == nil && cfg.Token != "" {
		go invSyncer.SyncIfChanged(ctx, cfg)
	}
	go sendIfLinked()

	for {
		select {
		case <-ctx.Done():
			log.Println("Shutting down sistem-agent")
			return

		case <-tzTicker.C:
			newLoc, newTZ := updater.DetectTimezone(ctx)
			mu.Lock()
			loc = newLoc
			tzName = newTZ
			mu.Unlock()
			if cfg, err := loadConfig(); err == nil && cfg.Token != "" {
				go invSyncer.SyncIfChanged(ctx, cfg)
			}

		case <-checkTicker.C:
			if cfg, err := loadConfig(); err == nil && cfg.IncusHost {
				_ = incushost.EnsureRunning(ctx)
				for _, act := range incushost.EnsureForwardingAllowed(ctx) {
					log.Printf("WARN: %s", act)
				}
			}
			cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			count, needsReb, err := updater.CheckPendingDetails(cctx)
			cancel()
			if err != nil {
				log.Printf("Update check error: %v", err)
				continue
			}
			mu.Lock()
			now := time.Now().UTC()
			st.PendingUpdates = count
			st.NeedsReboot = needsReb
			st.LastCheckAt = &now
			if count == 0 && strings.HasPrefix(st.LastUpdateStatus, "error:") {
				st.LastUpdateStatus = "ok (resuelto)"
			}
			_ = saveJSONFile(defaultStatePath, st, 0644)
			mu.Unlock()

		case <-reportTicker.C:
			mu.Lock()
			due := !time.Now().Before(nextUpdate)
			curLoc := loc
			curTZ := tzName
			mu.Unlock()

			if due {
				log.Println("Nighttime update window reached; checking and applying updates...")
				cfg, _ := loadConfig()
				mu.Lock()
				if retryDeadline.IsZero() {
					retryDeadline = time.Now().Add(20 * time.Minute)
					retryAttempt = 0
				}
				updating = true
				mu.Unlock()
				go sendIfLinked()

				uctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
				isSat := updater.IsSaturdayNight(time.Now(), curLoc)
				pending, needsReb, chkErr := updater.CheckPendingDetails(uctx)
				now := time.Now().UTC()

				var newNext time.Time
				needCoord := false
				if chkErr != nil {
					log.Printf("Nightly check failed: %v", chkErr)
					mu.Lock()
					st.LastUpdateAt = &now
					if time.Now().Add(5 * time.Minute).Before(retryDeadline) {
						retryAttempt++
						nextUpdate = time.Now().Add(5 * time.Minute)
						st.LastUpdateStatus = fmt.Sprintf("reintentando en 5m (intento %d)", retryAttempt)
					} else {
						updating = false
						retryDeadline = time.Time{}
						retryAttempt = 0
						st.LastUpdateStatus = shortError(chkErr)
						newNext = updater.NextUpdateAt(time.Now().Add(time.Minute), curLoc, telemetry.Collect().MachineID)
						nextUpdate = newNext
						needCoord = true
					}
					_ = saveJSONFile(defaultStatePath, st, 0644)
					mu.Unlock()
				} else if pending > 0 || (isSat && updater.RebootRequiredNow()) {
					var preReboot func()
					if cfg.IncusHost {
						preReboot = func() {
							log.Println("Incus host mode: gracefully stopping running instances before Saturday reboot...")
							mu.Lock()
							st.ResumeInstances = incushost.RunningInstances(uctx)
							_ = saveJSONFile(defaultStatePath, st, 0644)
							mu.Unlock()
							incushost.GracefulShutdownAll(uctx)
						}
					}
					rebooted, upgErr := updater.RunUnattendedUpgrade(uctx, isSat, !cfg.DisableAutoReboot, preReboot)
					if cfg.IncusHost && !rebooted {
						_ = incushost.EnsureRunning(uctx)
						_ = incushost.WaitReady(uctx)
					}
					remCount, remReb, _ := updater.CheckPendingDetails(uctx)
					if upgErr != nil {
						log.Printf("Nightly upgrade failed: %v", upgErr)
						mu.Lock()
						st.LastUpdateAt = &now
						st.PendingUpdates = pending
						st.NeedsReboot = needsReb
						if time.Now().Add(5 * time.Minute).Before(retryDeadline) {
							retryAttempt++
							nextUpdate = time.Now().Add(5 * time.Minute)
							st.LastUpdateStatus = fmt.Sprintf("reintentando en 5m (intento %d)", retryAttempt)
						} else {
							updating = false
							retryDeadline = time.Time{}
							retryAttempt = 0
							st.LastUpdateStatus = shortError(upgErr)
							newNext = updater.NextUpdateAt(time.Now().Add(time.Minute), curLoc, telemetry.Collect().MachineID)
							nextUpdate = newNext
							needCoord = true
						}
						_ = saveJSONFile(defaultStatePath, st, 0644)
						mu.Unlock()
					} else {
						log.Printf("Nightly upgrade succeeded (pending before=%d, remaining=%d, rebooted=%v)", pending, remCount, rebooted)
						mu.Lock()
						updating = false
						retryDeadline = time.Time{}
						retryAttempt = 0
						st.LastUpdateAt = &now
						st.LastUpdateStatus = fmt.Sprintf("ok (%d paq.)", pending)
						st.PendingUpdates = remCount
						st.NeedsReboot = remReb
						newNext = updater.NextUpdateAt(time.Now().Add(time.Minute), curLoc, telemetry.Collect().MachineID)
						nextUpdate = newNext
						needCoord = true
						_ = saveJSONFile(defaultStatePath, st, 0644)
						mu.Unlock()
						if cfg.Token != "" {
							go invSyncer.SyncIfChanged(ctx, cfg)
						}
					}
				} else {
					log.Println("Nightly check: no pending updates.")
					mu.Lock()
					updating = false
					retryDeadline = time.Time{}
					retryAttempt = 0
					st.LastUpdateAt = &now
					st.LastUpdateStatus = "up_to_date"
					st.PendingUpdates = 0
					st.NeedsReboot = updater.RebootRequiredNow()
					newNext = updater.NextUpdateAt(time.Now().Add(time.Minute), curLoc, telemetry.Collect().MachineID)
					nextUpdate = newNext
					needCoord = true
					_ = saveJSONFile(defaultStatePath, st, 0644)
					mu.Unlock()
				}
				cancel()

				if needCoord && cfg.Token != "" {
					go func(proposed time.Time) {
						sctx, scancel := context.WithTimeout(ctx, 20*time.Second)
						defer scancel()
						if assigned, ok := coordinateSchedule(sctx, cfg, proposed, curTZ); ok {
							mu.Lock()
							nextUpdate = assigned
							mu.Unlock()
						}
					}(newNext)
				}
			}

			go sendIfLinked()
		}
	}
}

func buildReport(m telemetry.SystemMetrics, tzName string, loc *time.Location, nextUpdate time.Time, st AgentState, autoReboot bool, updating bool, outage *protocol.OutageEvent) protocol.TelemetryReport {
	rebootReq := st.NeedsReboot || updater.RebootRequiredNow()
	var rebootAt *time.Time
	if rebootReq {
		sat := updater.NextSaturdayUpdateAt(time.Now(), loc, nextUpdate)
		rebootAt = &sat
	}
	return protocol.TelemetryReport{
		MachineID:         m.MachineID,
		Hostname:          m.Hostname,
		OS:                m.OS,
		Arch:              m.Arch,
		AgentVersion:      Version,
		Timestamp:         time.Now().UTC(),
		UptimeSeconds:     m.UptimeSeconds,
		CPUUsagePct:       m.CPUUsagePct,
		LoadAvg1:          m.LoadAvg1,
		LoadAvg5:          m.LoadAvg5,
		LoadAvg15:         m.LoadAvg15,
		RAMTotalBytes:     m.RAMTotalBytes,
		RAMUsableBytes:    m.RAMUsableBytes,
		DiskTotalBytes:    m.DiskTotalBytes,
		DiskUsableBytes:   m.DiskUsableBytes,
		Timezone:          tzName,
		PendingUpdates:    st.PendingUpdates,
		NextUpdateAt:      nextUpdate,
		LastUpdateAt:      st.LastUpdateAt,
		LastUpdateStatus:  st.LastUpdateStatus,
		RebootRequired:    rebootReq,
		RebootScheduledAt: rebootAt,
		AutoRebootEnabled: autoReboot,
		Updating:          updating,
		Outage:            outage,
	}
}

func signedPost(ctx context.Context, cfg AgentConfig, path string, payload any, timeout time.Duration) ([]byte, error) {
	keyID, secret, err := security.ParseToken(cfg.Token)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	nonce, err := security.GenerateNonce()
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := security.SignRequest(secret, http.MethodPost, path, ts, nonce, body)

	endpoint := fmt.Sprintf("https://%s%s", cfg.APIDomain, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sistem-agent/"+Version)
	req.Header.Set(security.HeaderKeyID, keyID)
	req.Header.Set(security.HeaderTimestamp, ts)
	req.Header.Set(security.HeaderNonce, nonce)
	req.Header.Set(security.HeaderSignature, sig)

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func sendReport(ctx context.Context, cfg AgentConfig, report protocol.TelemetryReport) ([]byte, error) {
	return signedPost(ctx, cfg, "/api-v1/report", report, 12*time.Second)
}

func coordinateSchedule(ctx context.Context, cfg AgentConfig, proposed time.Time, tzName string) (time.Time, bool) {
	req := protocol.ScheduleRequest{
		ProposedAt: proposed,
		Timezone:   tzName,
	}
	raw, err := signedPost(ctx, cfg, "/api-v1/schedule", req, 20*time.Second)
	if err != nil {
		return proposed, false
	}
	var resp protocol.ScheduleResponse
	if err := json.Unmarshal(raw, &resp); err != nil || resp.AssignedAt.IsZero() {
		return proposed, false
	}
	return resp.AssignedAt, true
}

func loadConfig() (AgentConfig, error) {
	var cfg AgentConfig
	data, err := os.ReadFile(defaultConfigPath)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func loadState() AgentState {
	var st AgentState
	data, err := os.ReadFile(defaultStatePath)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveJSONFile(path string, v any, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func shortError(err error) string {
	s := err.Error()
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) > 70 {
		s = s[:67] + "..."
	}
	return "error: " + s
}

func computeMetricPercentages(m telemetry.SystemMetrics) (ramPct, cpuPct, diskPct int) {
	if m.RAMTotalBytes > 0 {
		ramPct = int(((m.RAMTotalBytes - m.RAMUsableBytes) * 100) / m.RAMTotalBytes)
	}
	cpuPct = int(m.CPUUsagePct + 0.5)
	if m.DiskTotalBytes > 0 {
		diskPct = int(((m.DiskTotalBytes - m.DiskUsableBytes) * 100) / m.DiskTotalBytes)
	}
	return ramPct, cpuPct, diskPct
}
