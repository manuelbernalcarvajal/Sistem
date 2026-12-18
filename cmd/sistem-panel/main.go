package main

import (
	"bufio"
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
	"sync"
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
	defaultHistoryPath       = "/var/lib/sistem-panel/history.json"
	defaultLogsPath          = "/var/lib/sistem-panel/logs.json"
	defaultVulnsPath         = "/var/lib/sistem-panel/vulns.json"
	defaultConfigPath        = "/etc/sistem/panel.json"
	defaultAdminCfgPath      = "/etc/sistem/admin.json"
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
	case "admin":
		cmdAdmin(os.Args[2:])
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
  sistem-panel admin enable [--password <password>]
  sistem-panel admin disable
  sistem-panel admin status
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
		if hs, err := panel.NewHistoryStore(defaultHistoryPath); err == nil {
			hs.DeleteNode(deleted.KeyID)
		}
		if ls, err := panel.NewLogStore(defaultLogsPath); err == nil {
			ls.DeleteNode(deleted.KeyID)
		}
		if vs, err := panel.NewVulnScanner(defaultVulnsPath); err == nil {
			vs.DeleteNode(deleted.KeyID)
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
	historyStore, err := panel.NewHistoryStore(defaultHistoryPath)
	if err != nil {
		log.Fatalf("Failed to initialize history store: %v", err)
	}
	logStore, err := panel.NewLogStore(defaultLogsPath)
	if err != nil {
		log.Fatalf("Failed to initialize log store: %v", err)
	}
	vulnScanner, err := panel.NewVulnScanner(defaultVulnsPath)
	if err != nil {
		log.Fatalf("Failed to initialize vuln scanner: %v", err)
	}
	coord := panel.NewCoordinator(panel.DefaultCoordEvalDelay)

	baseDom := strings.ToLower(strings.TrimSpace(*domain))
	apiDom := strings.ToLower(strings.TrimSpace(*apiDomain))
	if apiDom == "" && baseDom != "" {
		apiDom = "api." + baseDom
	}

	indexHTML, err := panel.WebAssets.ReadFile("web/index.html")
	if err != nil {
		log.Fatalf("Failed to read embedded index.html: %v", err)
	}
	appJS, err := panel.WebAssets.ReadFile("web/app.js")
	if err != nil {
		log.Fatalf("Failed to read embedded app.js: %v", err)
	}

	var limiterMu sync.Mutex
	loginLimiter := panel.NewLoginRateLimiter()

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := stripPort(strings.ToLower(r.Host))
		isAPIHost := false
		if apiDom != "" {
			isAPIHost = host == apiDom
		} else {
			isAPIHost = strings.HasPrefix(host, "api.")
		}

		if isAPIHost || r.URL.Path == "/api-v1/report" || r.URL.Path == "/api-v1/schedule" || r.URL.Path == "/api-v1/inventory" {
			handleAPI(w, r, store, historyStore, logStore, vulnScanner, coord)
			return
		}
		handleDashboard(w, r, store, historyStore, logStore, vulnScanner, indexHTML, appJS, &limiterMu, loginLimiter)
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go vulnScanner.Run(ctx)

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

func authenticateAPIRequest(w http.ResponseWriter, r *http.Request, store *panel.Store, maxBody int64) (panel.TokenRecord, []byte, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return panel.TokenRecord{}, nil, false
	}

	keyID := r.Header.Get(security.HeaderKeyID)
	ts := r.Header.Get(security.HeaderTimestamp)
	nonce := r.Header.Get(security.HeaderNonce)
	sig := r.Header.Get(security.HeaderSignature)

	if keyID == "" || ts == "" || nonce == "" || sig == "" {
		http.Error(w, "missing authentication headers", http.StatusUnauthorized)
		return panel.TokenRecord{}, nil, false
	}

	rec, ok, err := store.GetToken(keyID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return panel.TokenRecord{}, nil, false
	}
	if !ok {
		http.Error(w, "invalid or revoked token", http.StatusUnauthorized)
		return panel.TokenRecord{}, nil, false
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return panel.TokenRecord{}, nil, false
	}

	now := time.Now().UTC()
	if err := security.VerifyRequest(rec.Secret, r.Method, r.URL.Path, ts, nonce, sig, body, now); err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return panel.TokenRecord{}, nil, false
	}

	if !store.CheckAndRecordNonce(keyID, nonce, now) {
		http.Error(w, "replayed request", http.StatusUnauthorized)
		return panel.TokenRecord{}, nil, false
	}

	return rec, body, true
}

func handleAPI(w http.ResponseWriter, r *http.Request, store *panel.Store, historyStore *panel.HistoryStore, logStore *panel.LogStore, vulnScanner *panel.VulnScanner, coord *panel.Coordinator) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}

	switch r.URL.Path {
	case "/api-v1/report", "/v1/report":
		rec, body, ok := authenticateAPIRequest(w, r, store, 64*1024)
		if !ok {
			return
		}
		var report protocol.TelemetryReport
		if err := json.Unmarshal(body, &report); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		now := time.Now().UTC()
		if nodes, err := store.ListNodes(now); err == nil {
			for _, existing := range nodes {
				if existing.KeyID == rec.KeyID && now.Sub(existing.LastSeenAt) > 2*time.Minute {
					historyStore.RecordOutage(rec.KeyID, rec.Name, existing.LastSeenAt, now, now)
				}
			}
		}

		if err := store.RecordReport(rec.KeyID, report, now); err != nil {
			http.Error(w, "failed to store report", http.StatusInternalServerError)
			return
		}

		if len(report.BufferedSamples) > 0 {
			historyStore.AddBufferedSamples(rec.KeyID, rec.Name, report.BufferedSamples, now)
		}
		ramPct, cpuPct, diskPct := computePercentages(report)
		historyStore.RecordSample(rec.KeyID, rec.Name, ramPct, cpuPct, diskPct, now)
		if report.Outage != nil {
			historyStore.RecordOutage(rec.KeyID, rec.Name, report.Outage.StartedAt, report.Outage.EndedAt, now)
		}
		if len(report.Logs) > 0 {
			logStore.Append(rec.KeyID, rec.Name, report.Logs, now)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{
			Status:         "ok",
			UrgentPackages: vulnScanner.UrgentPackagesFor(rec.KeyID),
		})

	case "/api-v1/inventory":
		rec, body, ok := authenticateAPIRequest(w, r, store, 256*1024)
		if !ok {
			return
		}
		var inv protocol.InventoryReport
		if err := json.Unmarshal(body, &inv); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		vulnScanner.UpdateInventory(rec.KeyID, rec.Name, inv)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))

	case "/api-v1/schedule":
		rec, body, ok := authenticateAPIRequest(w, r, store, 64*1024)
		if !ok {
			return
		}
		var req protocol.ScheduleRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		resp := coord.Evaluate(r.Context(), rec.KeyID, req.ProposedAt, req.Timezone)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)

	default:
		http.NotFound(w, r)
	}
}

func handleDashboard(w http.ResponseWriter, r *http.Request, store *panel.Store, historyStore *panel.HistoryStore, logStore *panel.LogStore, vulnScanner *panel.VulnScanner, indexHTML, appJS []byte, limiterMu *sync.Mutex, limiter *panel.LoginRateLimiter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

	adminCfg, adminErr := panel.LoadAdminConfig(defaultAdminCfgPath)
	adminEnabled := adminErr == nil && adminCfg.Enabled

	switch r.URL.Path {
	case "/", "/index.html":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)

	case "/app.js":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(appJS)

	case "/api/status":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		now := time.Now().UTC()
		nodes, err := store.ListNodes(now)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		type publicNodeStatus struct {
			Name              string     `json:"name"`
			Online            bool       `json:"online"`
			LastSeenAt        time.Time  `json:"last_seen_at"`
			RAMLevel          string     `json:"ram_level"`
			RAMUsedPct        int        `json:"ram_used_pct"`
			CPULevel          string     `json:"cpu_level"`
			CPUUsedPct        int        `json:"cpu_used_pct"`
			DiskLevel         string     `json:"disk_level"`
			DiskUsedPct       int        `json:"disk_used_pct"`
			Timezone          string     `json:"timezone"`
			PendingUpdates    int        `json:"pending_updates"`
			NextUpdateAt      time.Time  `json:"next_update_at"`
			LastUpdateStatus  string     `json:"last_update_status,omitempty"`
			RebootRequired    bool       `json:"reboot_required,omitempty"`
			RebootScheduledAt *time.Time `json:"reboot_scheduled_at,omitempty"`
			AutoRebootEnabled bool       `json:"auto_reboot_enabled"`
			Updating          bool       `json:"updating,omitempty"`
		}
		public := make([]publicNodeStatus, 0, len(nodes))
		for _, n := range nodes {
			r := n.Report
			ramPct, cpuPct, diskPct := computePercentages(r)
			public = append(public, publicNodeStatus{
				Name:              n.Name,
				Online:            n.Online,
				LastSeenAt:        n.LastSeenAt,
				RAMLevel:          usageLevelLabel(ramPct, 50, 80),
				RAMUsedPct:        ramPct,
				CPULevel:          usageLevelLabel(cpuPct, 40, 75),
				CPUUsedPct:        cpuPct,
				DiskLevel:         usageLevelLabel(diskPct, 50, 80),
				DiskUsedPct:       diskPct,
				Timezone:          r.Timezone,
				PendingUpdates:    r.PendingUpdates,
				NextUpdateAt:      r.NextUpdateAt,
				LastUpdateStatus:  r.LastUpdateStatus,
				RebootRequired:    r.RebootRequired,
				RebootScheduledAt: r.RebootScheduledAt,
				AutoRebootEnabled: r.AutoRebootEnabled,
				Updating:          r.Updating,
			})
		}
		resp := struct {
			AdminEnabled bool               `json:"admin_enabled,omitempty"`
			Nodes        []publicNodeStatus `json:"nodes"`
		}{
			AdminEnabled: adminEnabled,
			Nodes:        public,
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(resp)

	case "/api/history":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(historyStore.ListHistory(time.Now().UTC()))

	case "/api/admin/login":
		if !adminEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := clientIP(r)
		now := time.Now().UTC()
		limiterMu.Lock()
		allowed := limiter.Allow(ip, now)
		limiterMu.Unlock()
		if !allowed {
			http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
			return
		}
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !adminCfg.VerifyPassword(req.Password) {
			limiterMu.Lock()
			limiter.RecordFailure(ip, now)
			limiterMu.Unlock()
			http.Error(w, "invalid password", http.StatusUnauthorized)
			return
		}
		limiterMu.Lock()
		limiter.Reset(ip)
		limiterMu.Unlock()

		isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		tok := adminCfg.CreateSessionToken(now)
		http.SetCookie(w, &http.Cookie{
			Name:     panel.AdminCookieName,
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPS,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   12 * 3600,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))

	case "/api/admin/logout":
		if !adminEnabled {
			http.NotFound(w, r)
			return
		}
		isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{
			Name:     panel.AdminCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPS,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))

	case "/api/admin/nodes":
		if !adminEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !panel.IsAdminAuthenticated(r, adminCfg, time.Now().UTC()) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		nodes, err := store.ListNodes(time.Now().UTC())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(nodes)

	case "/api/admin/logs":
		if !adminEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !panel.IsAdminAuthenticated(r, adminCfg, time.Now().UTC()) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(logStore.List(time.Now().UTC()))

	case "/api/admin/vulns":
		if !adminEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !panel.IsAdminAuthenticated(r, adminCfg, time.Now().UTC()) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(vulnScanner.ListFindings())

	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))

	default:
		http.NotFound(w, r)
	}
}

func computePercentages(r protocol.TelemetryReport) (ramPct, cpuPct, diskPct int) {
	if r.RAMTotalBytes > 0 {
		ramPct = int(((r.RAMTotalBytes - r.RAMUsableBytes) * 100) / r.RAMTotalBytes)
	}
	cpuPct = int(r.CPUUsagePct + 0.5)
	if r.DiskTotalBytes > 0 {
		diskPct = int(((r.DiskTotalBytes - r.DiskUsableBytes) * 100) / r.DiskTotalBytes)
	}
	return ramPct, cpuPct, diskPct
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

func clientIP(r *http.Request) string {
	remote := stripPort(r.RemoteAddr)
	ip := net.ParseIP(remote)
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			return cf
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
	}
	return remote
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

func cmdAdmin(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sistem-panel admin <enable|disable|status>")
		os.Exit(1)
	}

	switch args[0] {
	case "enable":
		fs := flag.NewFlagSet("admin enable", flag.ExitOnError)
		password := fs.String("password", "", "Admin password (prompted if omitted)")
		_ = fs.Parse(args[1:])

		pw := strings.TrimSpace(*password)
		if pw == "" {
			fmt.Print("Enter admin password: ")
			reader := bufio.NewReader(os.Stdin)
			line, _ := reader.ReadString('\n')
			pw = strings.TrimSpace(line)
		}
		if len(pw) < 6 {
			fmt.Fprintln(os.Stderr, "Error: password must be at least 6 characters")
			os.Exit(1)
		}

		cfg, err := panel.NewAdminConfig(pw)
		if err != nil {
			log.Fatalf("Failed to generate admin config: %v", err)
		}
		if err := panel.SaveAdminConfig(defaultAdminCfgPath, cfg); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultAdminCfgPath, err)
		}
		fmt.Println("Admin menu enabled on the web panel.")

	case "disable":
		cfg := panel.AdminConfig{Enabled: false}
		if err := panel.SaveAdminConfig(defaultAdminCfgPath, cfg); err != nil {
			log.Fatalf("Failed to save %s: %v", defaultAdminCfgPath, err)
		}
		fmt.Println("Admin menu disabled.")

	case "status":
		cfg, err := panel.LoadAdminConfig(defaultAdminCfgPath)
		if err != nil || !cfg.Enabled {
			fmt.Println("Admin Menu:      disabled (factory default)")
			return
		}
		fmt.Println("Admin Menu:      enabled")

	default:
		fmt.Fprintf(os.Stderr, "Unknown admin subcommand: %s\n", args[0])
		os.Exit(1)
	}
}
