package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderKeyID     = "X-Sistem-Key-Id"
	HeaderTimestamp = "X-Sistem-Timestamp"
	HeaderNonce     = "X-Sistem-Nonce"
	HeaderSignature = "X-Sistem-Signature"

	MaxClockSkew = 5 * time.Minute
)

// ParseToken splits a combined token of format "sk_<keyID>.<secret>"
// and returns keyID and secret.
func ParseToken(token string) (keyID string, secret string, err error) {
	token = strings.TrimSpace(token)
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid token format: expected <key_id>.<secret>")
	}
	return parts[0], parts[1], nil
}

// GenerateToken creates a new random keyID and secret, returning (keyID, secret, fullToken, error).
func GenerateToken() (string, string, string, error) {
	idBytes := make([]byte, 6)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", "", err
	}
	secBytes := make([]byte, 32)
	if _, err := rand.Read(secBytes); err != nil {
		return "", "", "", err
	}
	keyID := "sk_" + hex.EncodeToString(idBytes)
	secret := base64.RawURLEncoding.EncodeToString(secBytes)
	return keyID, secret, keyID + "." + secret, nil
}

// GenerateNonce returns a random 16-byte hex nonce.
func GenerateNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SignRequest computes the HMAC-SHA256 signature for an HTTP request.
func SignRequest(secret, method, path, timestamp, nonce string, body []byte) string {
	bodyHash := sha256.Sum256(body)
	canonical := fmt.Sprintf("%s\n%s\n%s\n%s\n%s",
		strings.ToUpper(method),
		path,
		timestamp,
		nonce,
		hex.EncodeToString(bodyHash[:]),
	)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRequest validates timestamp freshness and HMAC-SHA256 signature in constant time.
func VerifyRequest(secret, method, path, timestamp, nonce, signature string, body []byte, now time.Time) error {
	if timestamp == "" || nonce == "" || signature == "" {
		return errors.New("missing authentication headers")
	}
	tsSec, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp header")
	}
	reqTime := time.Unix(tsSec, 0)
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkew {
		return errors.New("request timestamp outside allowed clock skew")
	}

	expected := SignRequest(secret, method, path, timestamp, nonce, body)
	expectedBytes, err := hex.DecodeString(expected)
	if err != nil {
		return err
	}
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	if !hmac.Equal(expectedBytes, sigBytes) {
		return errors.New("invalid signature")
	}
	return nil
}
