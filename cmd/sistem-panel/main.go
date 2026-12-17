package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/panel"
	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
	"github.com/manuelbernalcarvajal/Sistem/internal/security"
	"github.com/manuelbernalcarvajal/Sistem/internal/telegram"
)

var Version = "0.1.0-dev"

const (
	defaultStatePath         = "/var/lib/sistem-panel/state.json"
	defaultConfigPath        = "/etc/sistem/panel.json"
	defaultTelegramCfgPath   = "/etc/sistem/telegram.json"
	defaultTelegramStatePath = "/var/lib/sistem-panel/telegram_state.json"
)

type PanelConfig struct {
	Listen    string `json:"listen"`
	Domain    string `json:"domain"`
	APIDomain string `json:"api_domain"`
}

func main() {
	if len(os.Args) < 2 {
		cmdServe(nil)
		return
	}

	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "token":
		cmdToken(os.Args[2:])
	case "telegram":
		cmdTelegram(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("sistem-panel %s\n", Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`sistem-panel - Status dashboard & signed telemetry receiver

Usage:
  sistem-panel serve [--listen :8080] [--domain <domain>] [--api-domain <api.domain>]
  sistem-panel token create --name <node-name> [--domain <panel-domain>]
  sistem-panel token list
  sistem-panel token delete <key_id_or_name>
  sistem-panel telegram enable --token <bot_token>
  sistem-panel telegram disable
  sistem-panel telegram status
  sistem-panel version`)
}

func cmdToken(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sistem-panel token <create|list|delete>")
		os.Exit(1)
	}

	store, err := panel.NewStore(defaultStatePath)
	if err != nil {
		log.Fatalf("Failed to open store: %v", err)
	}

	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("token create", flag.ExitOnError)
		name := fs.String("name", "", "Name for this host/container (e.g. incus-host-01)")
		domain := fs.String("domain", "<tu-dominio-panel>", "Base domain of this panel for the copy-paste command")
		_ = fs.Parse(args[1:])

		if strings.TrimSpace(*name) == "" {
			fmt.Fprintln(os.Stderr, "Error: --name is required")
			os.Exit(1)
		}
		rec, fullToken, err := store.CreateToken(strings.TrimSpace(*name))
		if err != nil {
			log.Fatalf("Failed to create token: %v", err)
		}
		fmt.Printf("Token created:\n")
		fmt.Printf("  Key ID: %s\n", rec.KeyID)
		fmt.Printf("  Name:   %s\n", rec.Name)
		fmt.Printf("  Token:  %s\n\n", fullToken)
		fmt.Printf("Run on the client node:\n")
		fmt.Printf("  sudo sistem-agent link --domain %s --token %s\n", *domain, fullToken)

	case "list":
		tokens, err := store.ListTokens()
		if err != nil {
			log.Fatalf("Failed to list tokens: %v", err)
		}
		if len(tokens) == 0 {
			fmt.Println("No tokens registered.")
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "KEY ID\tNAME\tCREATED AT\tLAST USED")
		for _, t := range tokens {
			last := "never"
			if t.LastUsedAt != nil {
				last = t.LastUsedAt.Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.KeyID, t.Name, t.CreatedAt.Format(time.RFC3339), last)
		}
		_ = w.Flush()

	case "delete", "revoke", "rm":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: sistem-panel token delete <key_id_or_name>")
			os.Exit(1)
		}
		deleted, err := store.DeleteToken(args[1])
		if err != nil {
			log.Fatalf("Failed to delete token: %v", err)
		}
		fmt.Printf("Deleted token %s (%s). Future requests with this token will be rejected.\n", deleted.KeyID, deleted.Name)

	default:
		fmt.Fprintf(os.Stderr, "Unknown token subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func cmdServe(args []string) {
	cfg := loadPanelConfig()
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", cfg.Listen, "HTTP listen address")
	domain := fs.String("domain", cfg.Domain, "Base domain for status dashboard (optional)")
	apiDomain := fs.String("api-domain", cfg.APIDomain, "API domain for signed telemetry (defaults to api.<domain> or api.*)")
	statePath := fs.String("state", defaultStatePath, "Path to persistent state file")
	_ = fs.Parse(args)

	store, err := panel.NewStore(*statePath)
	if err != nil {
		log.Fatalf("Failed to initialize store: %v", err)
	}

	baseDom := strings.ToLower(strings.TrimSpace(*domain))
	apiDom := strings.ToLower(strings.TrimSpace(*apiDomain))
	if apiDom == "" && baseDom != "" {
		apiDom = "api." + baseDom
	}

	indexHTML, err := panel.WebAssets.ReadFile("web/index.html")
	if err != nil {
		log.Fatalf("Failed to read embedded index.html: %v", err)
	}

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := stripPort(strings.ToLower(r.Host))
		isAPIHost := false
		if apiDom != "" {
			isAPIHost = host == apiDom
		} else {
			isAPIHost = strings.HasPrefix(host, "api.")
		}

		if isAPIHost || r.URL.Path == "/api-v1/report" {
			handleAPI(w, r, store)
			return
		}
		handleDashboard(w, r, store, indexHTML)
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if tgCfg, err := telegram.LoadConfig(defaultTelegramCfgPath); err == nil && tgCfg.Enabled && tgCfg.Token != "" {
		tgClient := telegram.NewClient(tgCfg.Token)
		if bot, err := telegram.NewBot(tgClient, store, defaultTelegramStatePath); err != nil {
			log.Printf("Failed to initialize Telegram bot: %v", err)
		} else {
			log.Printf("Starting optional Telegram bot (@%s)", tgCfg.Username)
			go bot.Run(ctx)
		}
	}

	go func() {
		log.Printf("sistem-panel %s listening on %s (base=%q api=%q)", Version, *listen, baseDom, apiDom)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down sistem-panel...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

func handleAPI(w http.ResponseWriter, r *http.Request, store *panel.Store) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.URL.Path != "/api-v1/report" && r.URL.Path != "/v1/report" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	keyID := r.Header.Get(security.HeaderKeyID)
	ts := r.Header.Get(security.HeaderTimestamp)
	nonce := r.Header.Get(security.HeaderNonce)
	sig := r.Header.Get(security.HeaderSignature)

	if keyID == "" || ts == "" || nonce == "" || sig == "" {
		http.Error(w, "missing authentication headers", http.StatusUnauthorized)
		return
	}

	rec, ok, err := store.GetToken(keyID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "invalid or revoked token", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	if err := security.VerifyRequest(rec.Secret, r.Method, r.URL.Path, ts, nonce, sig, body, now); err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	if !store.CheckAndRecordNonce(keyID, nonce, now) {
		http.Error(w, "replayed request", http.StatusUnauthorized)
		return
	}

	var report protocol.TelemetryReport
	if err := json.Unmarshal(body, &report); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	if err := store.RecordReport(keyID, report, now); err != nil {
		http.Error(w, "failed to store report", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func handleDashboard(w http.ResponseWriter, r *http.Request, store *panel.Store, indexHTML []byte) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Path {
	case "/", "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	case "/api/status":
		nodes, err := store.ListNodes(time.Now().UTC())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		type publicNodeStatus struct {
			Name             string    `json:"name"`
			Online           bool      `json:"online"`
			LastSeenAt       time.Time `json:"last_seen_at"`
			RAMLevel         string    `json:"ram_level"`
			RAMUsedPct       int       `json:"ram_used_pct"`
			CPULevel         string    `json:"cpu_level"`
			CPUUsedPct       int       `json:"cpu_used_pct"`
			DiskTotalBytes   uint64    `json:"disk_total_bytes"`
			DiskUsableBytes  uint64    `json:"disk_usable_bytes"`
			Timezone         string    `json:"timezone"`
			PendingUpdates   int       `json:"pending_updates"`
			NextUpdateAt     time.Time `json:"next_update_at"`
			LastUpdateStatus string    `json:"last_update_status,omitempty"`
		}
		public := make([]publicNodeStatus, 0, len(nodes))
		for _, n := range nodes {
			r := n.Report
			ramPct := 0
			if r.RAMTotalBytes > 0 {
				ramPct = int(((r.RAMTotalBytes - r.RAMUsableBytes) * 100) / r.RAMTotalBytes)
			}
			cpuPct := int(r.CPUUsagePct + 0.5)
			public = append(public, publicNodeStatus{
				Name:             n.Name,
				Online:           n.Online,
				LastSeenAt:       n.LastSeenAt,
				RAMLevel:         usageLevelLabel(ramPct, 50, 80),
				RAMUsedPct:       ramPct,
				CPULevel:         usageLevelLabel(cpuPct, 40, 75),
				CPUUsedPct:       cpuPct,
				DiskTotalBytes:   r.DiskTotalBytes,
				DiskUsableBytes:  r.DiskUsableBytes,
				Timezone:         r.Timezone,
				PendingUpdates:   r.PendingUpdates,
				NextUpdateAt:     r.NextUpdateAt,
				LastUpdateStatus: r.LastUpdateStatus,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(public)
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	default:
		http.NotFound(w, r)
	}
}

func usageLevelLabel(pct, warnAt, highAt int) string {
	if pct >= highAt {
		return "Alto"
	}
	if pct >= warnAt {
		return "Normal"
	}
	return "Bajo"
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func loadPanelConfig() PanelConfig {
	cfg := PanelConfig{
		Listen: ":8080",
	}
	data, err := os.ReadFile(defaultConfigPath)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	return cfg
}

func cmdTelegram(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sistem-panel telegram <enable|disable|status>")
		os.Exit(1)
	}

	switch args[0] {
	case "enable":
		fs := flag.NewFlagSet("telegram enable", flag.ExitOnError)
		token := fs.String("token", "", "Telegram Bot API token from @BotFather")
		_ = fs.Parse(args[1:])

		tok := strings.TrimSpace(*token)
		if tok == "" {
			fmt.Fprintln(os.Stderr, "Error: --token is required")
			os.Exit(1)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		client := telegram.NewClient(tok)
		me, err := client.GetMe(ctx)
		if err != nil {
			log.Fatalf("Invalid Telegram token (getMe failed): %v", err)
		}

		cfg := telegram.Config{
			Enabled:  true,
			Token:    tok,
			Username: me.Username,
		}
		if err := telegram.SaveConfig(defaultTelegramCfgPath, cfg); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultTelegramCfgPath, err)
		}
		fmt.Printf("Telegram bot enabled: @%s\n", me.Username)
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "restart", "sistem-panel").Run()
		}

	case "disable":
		cfg, err := telegram.LoadConfig(defaultTelegramCfgPath)
		if err != nil && !os.IsNotExist(err) {
			log.Fatalf("Failed to read %s: %v", defaultTelegramCfgPath, err)
		}
		cfg.Enabled = false
		cfg.Token = ""
		if err := telegram.SaveConfig(defaultTelegramCfgPath, cfg); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultTelegramCfgPath, err)
		}
		fmt.Println("Telegram bot disabled.")
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "restart", "sistem-panel").Run()
		}

	case "status":
		cfg, err := telegram.LoadConfig(defaultTelegramCfgPath)
		if err != nil || !cfg.Enabled || cfg.Token == "" {
			fmt.Println("Telegram Bot:    disabled")
			return
		}
		fmt.Printf("Telegram Bot:    enabled (@%s)\n", cfg.Username)
		if store, err := panel.NewStore(defaultStatePath); err == nil {
			if bot, err := telegram.NewBot(telegram.NewClient(cfg.Token), store, defaultTelegramStatePath); err == nil {
				fmt.Printf("Subscribed:      %d chats/groups\n", bot.SubscribedCount())
			}
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown telegram subcommand: %s\n", args[0])
		os.Exit(1)
	}
}
