package incushost

import (
	"strings"
	"testing"
)

func TestNftablesRules(t *testing.T) {
	rules := NftablesRules()
	if !strings.Contains(rules, "table inet sistem_incus") {
		t.Fatal("missing table inet sistem_incus")
	}
	if !strings.Contains(rules, `iifname "incusbr*" drop`) {
		t.Fatal("missing drop rule for incusbr* -> host")
	}
	if !strings.Contains(rules, "udp dport { 53, 67, 68, 547 } accept") {
		t.Fatal("missing DHCP/DNS allow rules")
	}
}
