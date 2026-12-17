package security

import (
	"testing"
	"time"
)

func TestGenerateAndParseToken(t *testing.T) {
	keyID, secret, full, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	parsedID, parsedSecret, err := ParseToken(full)
	if err != nil {
		t.Fatalf("ParseToken failed: %v", err)
	}
	if parsedID != keyID || parsedSecret != secret {
		t.Fatalf("mismatch: got (%s, %s), want (%s, %s)", parsedID, parsedSecret, keyID, secret)
	}
}

func TestSignAndVerifyRequest(t *testing.T) {
	_, secret, _, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	ts := "1700000000"
	nonce := "abc123"
	body := []byte(`{"hostname":"incus-01"}`)

	sig := SignRequest(secret, "POST", "/v1/report", ts, nonce, body)
	if err := VerifyRequest(secret, "POST", "/v1/report", ts, nonce, sig, body, now); err != nil {
		t.Fatalf("expected valid signature, got error: %v", err)
	}

	// Tampered body must fail
	if err := VerifyRequest(secret, "POST", "/v1/report", ts, nonce, sig, []byte(`{"hostname":"evil"}`), now); err == nil {
		t.Fatal("expected error for tampered body")
	}

	// Expired timestamp must fail
	if err := VerifyRequest(secret, "POST", "/v1/report", ts, nonce, sig, body, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected error for expired timestamp")
	}
}
