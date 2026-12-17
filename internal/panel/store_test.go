package panel

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

func TestStoreTokenLifecycleAndReport(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}

	rec, _, err := st.CreateToken("incus-host-01")
	if err != nil {
		t.Fatal(err)
	}

	tokens, err := st.ListTokens()
	if err != nil || len(tokens) != 1 {
		t.Fatalf("expected 1 token, got %d (err=%v)", len(tokens), err)
	}

	now := time.Now().UTC()
	if !st.CheckAndRecordNonce(rec.KeyID, "n1", now) {
		t.Fatal("first nonce should succeed")
	}
	if st.CheckAndRecordNonce(rec.KeyID, "n1", now) {
		t.Fatal("replayed nonce should fail")
	}

	err = st.RecordReport(rec.KeyID, protocol.TelemetryReport{
		Hostname:        "incus-host-01",
		RAMTotalBytes:   16 << 30,
		RAMUsableBytes:  10 << 30,
		DiskTotalBytes:  100 << 30,
		DiskUsableBytes: 70 << 30,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	nodes, err := st.ListNodes(now)
	if err != nil || len(nodes) != 1 || !nodes[0].Online {
		t.Fatalf("expected 1 online node, got %+v (err=%v)", nodes, err)
	}

	if _, err := st.DeleteToken(rec.KeyID); err != nil {
		t.Fatal(err)
	}
	tokens, _ = st.ListTokens()
	if len(tokens) != 0 {
		t.Fatalf("expected 0 tokens after delete, got %d", len(tokens))
	}
}
