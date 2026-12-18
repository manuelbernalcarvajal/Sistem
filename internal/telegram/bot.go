package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/manuelbernalcarvajal/Sistem/internal/panel"
	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const WarningLeadTime = 4 * time.Hour

type Config struct {
	Enabled  bool   `json:"enabled"`
	Token    string `json:"token"`
	Username string `json:"username,omitempty"`
}

type ChatState struct {
	StatusMessageID int64  `json:"status_message_id"`
	LastStatusText  string `json:"last_status_text"`
}

type botState struct {
	LastUpdateID  int64               `json:"last_update_id"`
	Chats         map[int64]ChatState `json:"chats"`
	WarnedUpdates map[string]string   `json:"warned_updates"`
}

type Bot struct {
	client    *Client
	store     *panel.Store
	statePath string
	mu        sync.Mutex
	state     botState
}

func LoadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func SaveConfig(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func NewBot(client *Client, store *panel.Store, statePath string) (*Bot, error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0750); err != nil {
		return nil, err
	}
	b := &Bot{
		client:    client,
		store:     store,
		statePath: statePath,
		state: botState{
			Chats:         make(map[int64]ChatState),
			WarnedUpdates: make(map[string]string),
		},
	}
	if data, err := os.ReadFile(statePath); err == nil {
		var st botState
		if json.Unmarshal(data, &st) == nil {
			if st.Chats == nil {
				st.Chats = make(map[int64]ChatState)
			}
			if st.WarnedUpdates == nil {
				st.WarnedUpdates = make(map[string]string)
			}
			b.state = st
		}
	}
	return b, nil
}

func (b *Bot) SubscribedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.state.Chats)
}

func (b *Bot) saveStateLocked() error {
	data, err := json.MarshalIndent(b.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, b.statePath)
}

func (b *Bot) Run(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("telegram bot recovered from panic: %v", r)
		}
	}()

	go b.pollLoop(ctx)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	b.SyncOnce(ctx, time.Now().UTC())

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.SyncOnce(ctx, time.Now().UTC())
		}
	}
}

func (b *Bot) pollLoop(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("telegram pollLoop recovered from panic: %v", r)
		}
	}()

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		b.mu.Lock()
		offset := b.state.LastUpdateID + 1
		b.mu.Unlock()

		updates, err := b.client.GetUpdates(ctx, offset, 30)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(apiErr.RetryAfter) * time.Second):
				}
				continue
			}
			log.Printf("telegram getUpdates error: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 2 * time.Second

		for _, u := range updates {
			b.handleUpdate(ctx, u)
		}
	}
}

func (b *Bot) handleUpdate(ctx context.Context, u Update) {
	var targetChatID int64
	var removeChat bool
	var sendFresh bool

	if u.MyChatMember != nil {
		targetChatID = u.MyChatMember.Chat.ID
		st := u.MyChatMember.NewChatMember.Status
		if st == "left" || st == "kicked" {
			removeChat = true
		} else if st == "member" || st == "administrator" {
			sendFresh = true
		}
	} else if u.Message != nil {
		targetChatID = u.Message.Chat.ID
		txt := strings.TrimSpace(u.Message.Text)
		if strings.HasPrefix(txt, "/ayuda") || strings.HasPrefix(txt, "/help") {
			_, _ = b.client.SendMessage(ctx, targetChatID,
				"ℹ️ <b>Sistem Bot</b>\n\n"+
					"• /estado — Muestra el estado en vivo (editado automáticamente sin spam).\n"+
					"• <b>Coordinación</b>: las actualizaciones se reparten cada 30 min.\n"+
					"• <b>Reinicios</b>: solo los sábados de madrugada, con aviso desde el lunes y alerta 4h antes.")
		}
		if strings.HasPrefix(txt, "/start") || strings.HasPrefix(txt, "/estado") || strings.HasPrefix(txt, "/status") || u.Message.Chat.Type == "private" {
			sendFresh = true
		}
	}

	b.mu.Lock()
	if u.UpdateID > b.state.LastUpdateID {
		b.state.LastUpdateID = u.UpdateID
	}
	if targetChatID != 0 {
		if removeChat {
			delete(b.state.Chats, targetChatID)
		} else if _, exists := b.state.Chats[targetChatID]; !exists {
			b.state.Chats[targetChatID] = ChatState{}
			sendFresh = true
		}
	}
	_ = b.saveStateLocked()
	b.mu.Unlock()

	if sendFresh && targetChatID != 0 && !removeChat {
		nodes, err := b.store.ListNodes(time.Now().UTC())
		if err != nil {
			return
		}
		statusText := FormatStatusMessage(nodes)
		b.sendFreshStatusToChat(ctx, targetChatID, statusText)
	}
}

// SyncOnce checks for upcoming 4-hour maintenance windows and updates live status messages.
func (b *Bot) SyncOnce(ctx context.Context, now time.Time) {
	nodes, err := b.store.ListNodes(now)
	if err != nil {
		return
	}

	statusText := FormatStatusMessage(nodes)
	warningText, warnedKeys := b.buildPendingWarning(nodes, now)

	b.mu.Lock()
	chatIDs := make([]int64, 0, len(b.state.Chats))
	for id := range b.state.Chats {
		chatIDs = append(chatIDs, id)
	}
	b.mu.Unlock()

	if len(chatIDs) == 0 {
		return
	}

	if warningText != "" {
		for _, chatID := range chatIDs {
			b.sendWarningAndRotateStatus(ctx, chatID, warningText, statusText)
		}
		b.mu.Lock()
		for k, v := range warnedKeys {
			b.state.WarnedUpdates[k] = v
		}
		_ = b.saveStateLocked()
		b.mu.Unlock()
		return
	}

	for _, chatID := range chatIDs {
		b.upsertStatusToChat(ctx, chatID, statusText)
	}
}

func (b *Bot) buildPendingWarning(nodes []protocol.NodeStatus, now time.Time) (string, map[string]string) {
	b.mu.Lock()
	alreadyWarned := make(map[string]string, len(b.state.WarnedUpdates))
	for k, v := range b.state.WarnedUpdates {
		alreadyWarned[k] = v
	}
	b.mu.Unlock()

	type dueNode struct {
		Name string
		When string
	}
	var due []dueNode
	newWarned := make(map[string]string)

	for _, n := range nodes {
		nextAt := n.Report.NextUpdateAt
		if nextAt.IsZero() {
			continue
		}
		diff := nextAt.Sub(now)
		if diff <= 0 || diff > WarningLeadTime {
			continue
		}
		key := nextAt.UTC().Format(time.RFC3339)
		if alreadyWarned[n.KeyID] == key {
			continue
		}
		newWarned[n.KeyID] = key
		due = append(due, dueNode{
			Name: n.Name,
			When: formatLocalTime(nextAt, n.Report.Timezone),
		})
	}

	if len(due) == 0 {
		return "", nil
	}

	sort.Slice(due, func(i, j int) bool { return due[i].Name < due[j].Name })
	var sb strings.Builder
	sb.WriteString("⚠️ <b>Aviso de actualización / reinicio (&lt; 4h)</b>\n\n")
	for _, d := range due {
		sb.WriteString(fmt.Sprintf("• <b>%s</b>: %s\n", html.EscapeString(d.Name), html.EscapeString(d.When)))
	}
	sb.WriteString("\n<i>El estado en vivo continúa debajo de este aviso.</i>")
	return sb.String(), newWarned
}

func (b *Bot) sendWarningAndRotateStatus(ctx context.Context, chatID int64, warningText, statusText string) {
	if _, err := b.client.SendMessage(ctx, chatID, warningText); err != nil {
		b.handleSendError(chatID, err)
		return
	}
	b.sendFreshStatusToChat(ctx, chatID, statusText)
}

func (b *Bot) sendFreshStatusToChat(ctx context.Context, chatID int64, statusText string) {
	b.mu.Lock()
	oldMsgID := b.state.Chats[chatID].StatusMessageID
	b.mu.Unlock()

	newMsgID, err := b.client.SendMessage(ctx, chatID, statusText)
	if err != nil {
		b.handleSendError(chatID, err)
		return
	}

	if oldMsgID > 0 {
		_ = b.client.DeleteMessage(ctx, chatID, oldMsgID)
	}

	b.mu.Lock()
	if _, exists := b.state.Chats[chatID]; exists {
		b.state.Chats[chatID] = ChatState{
			StatusMessageID: newMsgID,
			LastStatusText:  statusText,
		}
		_ = b.saveStateLocked()
	}
	b.mu.Unlock()
}

func (b *Bot) upsertStatusToChat(ctx context.Context, chatID int64, statusText string) {
	b.mu.Lock()
	cs, exists := b.state.Chats[chatID]
	b.mu.Unlock()
	if !exists {
		return
	}

	if cs.StatusMessageID == 0 {
		b.sendFreshStatusToChat(ctx, chatID, statusText)
		return
	}
	if cs.LastStatusText == statusText {
		return
	}

	err := b.client.EditMessageText(ctx, chatID, cs.StatusMessageID, statusText)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			if apiErr.IsNotModified() {
				b.mu.Lock()
				if cur, ok := b.state.Chats[chatID]; ok {
					cur.LastStatusText = statusText
					b.state.Chats[chatID] = cur
					_ = b.saveStateLocked()
				}
				b.mu.Unlock()
				return
			}
			if apiErr.IsForbidden() {
				b.handleSendError(chatID, err)
				return
			}
			// If message was deleted manually or too old to edit, send a fresh one
			if apiErr.Code == 400 {
				b.sendFreshStatusToChat(ctx, chatID, statusText)
				return
			}
		}
		return
	}

	b.mu.Lock()
	if cur, ok := b.state.Chats[chatID]; ok {
		cur.LastStatusText = statusText
		b.state.Chats[chatID] = cur
		_ = b.saveStateLocked()
	}
	b.mu.Unlock()
}

func (b *Bot) handleSendError(chatID int64, err error) {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.IsForbidden() {
		b.mu.Lock()
		delete(b.state.Chats, chatID)
		_ = b.saveStateLocked()
		b.mu.Unlock()
	}
}

// FormatStatusMessage builds the sanitized public status message for Telegram.
func FormatStatusMessage(nodes []protocol.NodeStatus) string {
	var sb strings.Builder
	sb.WriteString("🖥 <b>Sistem — Estado de Infraestructura</b>\n\n")

	if len(nodes) == 0 {
		sb.WriteString("<i>No hay nodos reportando todavía.</i>")
		return sb.String()
	}

	onlineCount := 0
	pendingTotal := 0
	for _, n := range nodes {
		if n.Online {
			onlineCount++
		}
		pendingTotal += n.Report.PendingUpdates
	}

	sb.WriteString(fmt.Sprintf("En línea: <b>%d/%d</b> · Pendientes: <b>%d paq.</b>\n\n", onlineCount, len(nodes), pendingTotal))

	var reboots []string
	for _, n := range nodes {
		r := n.Report
		icon := "🟢"
		stateLabel := "Online"
		if !n.Online {
			icon = "🔴"
			stateLabel = "Offline"
		} else if r.Updating {
			icon = "🔄"
			stateLabel = "Actualización en proceso"
		}

		ramPct := 0
		if r.RAMTotalBytes > 0 {
			ramPct = int(((r.RAMTotalBytes - r.RAMUsableBytes) * 100) / r.RAMTotalBytes)
		}
		cpuPct := int(r.CPUUsagePct + 0.5)
		diskPct := 0
		if r.DiskTotalBytes > 0 {
			diskPct = int(((r.DiskTotalBytes - r.DiskUsableBytes) * 100) / r.DiskTotalBytes)
		}

		sb.WriteString(fmt.Sprintf("%s <b>%s</b> (%s)\n", icon, html.EscapeString(n.Name), stateLabel))
		sb.WriteString(fmt.Sprintf("   RAM: <b>%s</b> · CPU: <b>%s</b> · Disco: <b>%s</b>\n",
			levelLabel(ramPct, 50, 80), levelLabel(cpuPct, 40, 75), levelLabel(diskPct, 50, 80)))
		sb.WriteString(fmt.Sprintf("   Próx. act.: %s · %d paq.\n\n", html.EscapeString(formatLocalTime(r.NextUpdateAt, r.Timezone)), r.PendingUpdates))

		if r.RebootRequired && r.RebootScheduledAt != nil {
			mode := "auto"
			if !r.AutoRebootEnabled {
				mode = "manual"
			}
			reboots = append(reboots, fmt.Sprintf("• <b>%s</b>: %s (%s)", html.EscapeString(n.Name), html.EscapeString(formatLocalTime(*r.RebootScheduledAt, r.Timezone)), mode))
		}
	}

	if len(reboots) > 0 {
		sb.WriteString("🔄 <b>Reinicios programados (Sábado madrugada)</b>\n")
		sb.WriteString(strings.Join(reboots, "\n"))
	}

	return strings.TrimSpace(sb.String())
}

func levelLabel(pct, warnAt, highAt int) string {
	if pct >= highAt {
		return "Alto"
	}
	if pct >= warnAt {
		return "Normal"
	}
	return "Bajo"
}

func formatLocalTime(t time.Time, tzName string) string {
	if t.IsZero() {
		return "-"
	}
	if tzName != "" {
		if loc, err := time.LoadLocation(tzName); err == nil {
			t = t.In(loc)
			return fmt.Sprintf("%s (%s)", t.Format("02/01 15:04"), tzName)
		}
	}
	return t.UTC().Format("02/01 15:04") + " (UTC)"
}

func fmtBytes(b uint64) string {
	if b == 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
