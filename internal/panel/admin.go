package panel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const AdminCookieName = "sistem_admin_session"

type AdminConfig struct {
	Enabled       bool   `json:"enabled"`
	Salt          string `json:"salt"`
	PasswordHash  string `json:"password_hash"`
	SessionSecret string `json:"session_secret"`
}

func LoadAdminConfig(path string) (AdminConfig, error) {
	var cfg AdminConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func SaveAdminConfig(path string, cfg AdminConfig) error {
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

func HashPassword(password, salt string) string {
	// 100,000-round iterated HMAC-SHA256 key derivation (stdlib-only)
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(password))
	sum := mac.Sum(nil)
	for i := 0; i < 100000; i++ {
		h := sha256.New()
		h.Write(sum)
		h.Write([]byte(salt))
		sum = h.Sum(nil)
	}
	return hex.EncodeToString(sum)
}

func NewAdminConfig(password string) (AdminConfig, error) {
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return AdminConfig{}, err
	}
	secBytes := make([]byte, 32)
	if _, err := rand.Read(secBytes); err != nil {
		return AdminConfig{}, err
	}
	salt := hex.EncodeToString(saltBytes)
	return AdminConfig{
		Enabled:       true,
		Salt:          salt,
		PasswordHash:  HashPassword(password, salt),
		SessionSecret: base64.RawURLEncoding.EncodeToString(secBytes),
	}, nil
}

func (c AdminConfig) VerifyPassword(password string) bool {
	if !c.Enabled || c.Salt == "" || c.PasswordHash == "" {
		return false
	}
	got := HashPassword(password, c.Salt)
	return hmac.Equal([]byte(got), []byte(c.PasswordHash))
}

func (c AdminConfig) CreateSessionToken(now time.Time) string {
	exp := strconv.FormatInt(now.Add(12*time.Hour).Unix(), 10)
	mac := hmac.New(sha256.New, []byte(c.SessionSecret))
	mac.Write([]byte(exp))
	sig := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("%s.%s", exp, sig)
}

func (c AdminConfig) VerifySessionToken(token string, now time.Time) bool {
	if !c.Enabled || c.SessionSecret == "" {
		return false
	}
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return false
	}
	expSec, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix() > expSec {
		return false
	}
	mac := hmac.New(sha256.New, []byte(c.SessionSecret))
	mac.Write([]byte(parts[0]))
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(parts[1]))
}

func IsAdminAuthenticated(r *http.Request, cfg AdminConfig, now time.Time) bool {
	if !cfg.Enabled {
		return false
	}
	cookie, err := r.Cookie(AdminCookieName)
	if err != nil {
		return false
	}
	return cfg.VerifySessionToken(cookie.Value, now)
}

type failEntry struct {
	count     int
	blockedTo time.Time
	lastSeen  time.Time
}

type LoginRateLimiter struct {
	entries map[string]failEntry
}

func NewLoginRateLimiter() *LoginRateLimiter {
	return &LoginRateLimiter{entries: make(map[string]failEntry)}
}

func (l *LoginRateLimiter) Allow(ip string, now time.Time) bool {
	for k, e := range l.entries {
		if now.Sub(e.lastSeen) > 15*time.Minute && now.After(e.blockedTo) {
			delete(l.entries, k)
		}
	}
	e, ok := l.entries[ip]
	if !ok {
		return true
	}
	return !now.Before(e.blockedTo)
}

func (l *LoginRateLimiter) RecordFailure(ip string, now time.Time) {
	e := l.entries[ip]
	if now.Sub(e.lastSeen) > 5*time.Minute {
		e.count = 0
	}
	e.count++
	e.lastSeen = now
	if e.count >= 5 {
		e.blockedTo = now.Add(5 * time.Minute)
	}
	l.entries[ip] = e
}

func (l *LoginRateLimiter) Reset(ip string) {
	delete(l.entries, ip)
}
