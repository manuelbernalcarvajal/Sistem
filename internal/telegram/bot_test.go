package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/panel"
	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

func TestBotLiveEditAndFourHourWarningRotation(t *testing.T) {
	dir := t.TempDir()
	store, err := panel.NewStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := store.CreateToken("nodo-alpha")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 17, 23, 0, 0, 0, time.UTC)
	nextUpd := now.Add(3 * time.Hour) // within 4h window

	err = store.RecordReport(rec.KeyID, protocol.TelemetryReport{
		Hostname:        "secret-internal-host",
		OS:              "Debian",
		AgentVersion:    "9.9.9",
		RAMTotalBytes:   4 << 30,
		RAMUsableBytes:  3 << 30,
		CPUUsagePct:     12.5,
		DiskTotalBytes:  40 << 30,
		DiskUsableBytes: 30 << 30,
		Timezone:        "Europe/Madrid",
		NextUpdateAt:    nextUpd,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var calls []string
	var nextMsgID int64 = 100

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := strings.TrimPrefix(r.URL.Path, "/")
		mu.Lock()
		calls = append(calls, method)
		nextMsgID++
		id := nextMsgID
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"result": map[string]any{
				"message_id": id,
				"chat":       map[string]any{"id": 42, "type": "group"},
			},
		})
	}))
	defer srv.Close()

	client := NewClientWithBaseURL(srv.URL)
	bot, err := NewBot(client, store, filepath.Join(dir, "telegram_state.json"))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate /start from a user/group
	bot.handleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			Chat:      Chat{ID: 42, Type: "group"},
			Text:      "/start",
		},
	})

	// Check sanitized output does not leak hostname/OS/version
	nodes, _ := store.ListNodes(now)
	msg := FormatStatusMessage(nodes)
	if strings.Contains(msg, "secret-internal-host") || strings.Contains(msg, "Debian") || strings.Contains(msg, "9.9.9") {
		t.Fatalf("status message leaked sensitive info: %s", msg)
	}
	if !strings.Contains(msg, "RAM: <b>Bajo</b>") || !strings.Contains(msg, "CPU: <b>Bajo</b>") || !strings.Contains(msg, "Disco: <b>Bajo</b>") {
		t.Fatalf("expected Bajo RAM/CPU/Disco levels, got: %s", msg)
	}
	if strings.Contains(msg, "GiB") {
		t.Fatalf("expected no raw GiB disk sizes in Telegram message, got: %s", msg)
	}

	// SyncOnce should trigger 4h warning + fresh status + delete old status
	bot.SyncOnce(context.Background(), now)

	// Next SyncOnce with no changes should NOT send duplicate warning or edit
	mu.Lock()
	beforeIdle := len(calls)
	mu.Unlock()
	bot.SyncOnce(context.Background(), now.Add(1*time.Minute))
	mu.Lock()
	afterIdle := len(calls)
	mu.Unlock()
	if afterIdle != beforeIdle {
		t.Fatalf("expected no API calls when nothing changed, got %d new calls", afterIdle-beforeIdle)
	}

	// Update RAM to Alto -> should call editMessageText once
	_ = store.RecordReport(rec.KeyID, protocol.TelemetryReport{
		RAMTotalBytes:   4 << 30,
		RAMUsableBytes:  200 << 20, // ~95% used -> Alto
		CPUUsagePct:     85.0,      // Alto
		DiskTotalBytes:  40 << 30,
		DiskUsableBytes: 30 << 30,
		Timezone:        "Europe/Madrid",
		NextUpdateAt:    nextUpd,
	}, now.Add(2*time.Minute))

	bot.SyncOnce(context.Background(), now.Add(2*time.Minute))

	mu.Lock()
	lastCall := calls[len(calls)-1]
	mu.Unlock()
	if lastCall != "editMessageText" {
		t.Fatalf("expected editMessageText on state change, got %s (all calls: %v)", lastCall, calls)
	}
}
