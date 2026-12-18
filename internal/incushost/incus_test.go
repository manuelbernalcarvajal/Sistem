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
	if !strings.Contains(rules, "nd-router-solicit") {
		t.Fatal("missing ICMPv6 neighbor discovery allow rules")
	}
}

func TestInputNeedsFix(t *testing.T) {
	blocked := `-P INPUT ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited`
	need, _, reason := InputNeedsFix(blocked, "incusbr0", "udp", "67")
	if !need || reason == "" {
		t.Fatal("expected InputNeedsFix to detect blocking REJECT on DHCPv4")
	}

	okRules := `-P INPUT ACCEPT
-A INPUT -i incusbr0 -p udp -m udp --dport 67 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited`
	need, _, _ = InputNeedsFix(okRules, "incusbr0", "udp", "67")
	if need {
		t.Fatal("expected no fix needed when DHCPv4 ACCEPT is before REJECT")
	}
}

func TestParseManagedBridges(t *testing.T) {
	csv := `Enternet,bridge,YES,10.26.76.1/24,fd42:f8b3::1/64,,0,CREATED
enp0s6,physical,NO,,,,,
incusbr0,bridge,YES,10.70.152.1/24,fd42:5a28::1/64,,5,CREATED
br-prod,bridge,YES,10.99.0.1/24,,,2,CREATED
lo,loopback,NO,,,,,`

	got := ParseManagedBridges(csv)
	if len(got) != 2 || got[0] != "incusbr0" || got[1] != "br-prod" {
		t.Fatalf("unexpected bridges: %v", got)
	}
}

func TestForwardNeedsFix(t *testing.T) {
	blocked := `-P FORWARD ACCEPT
-A FORWARD -j REJECT --reject-with icmp-host-prohibited`
	needIn, needOut, reason := ForwardNeedsFix(blocked, "incusbr0")
	if !needIn || !needOut || reason == "" {
		t.Fatalf("expected both in and out needed, got (%v, %v, %q)", needIn, needOut, reason)
	}

	alreadyBefore := `-P FORWARD ACCEPT
-A FORWARD -i incusbr0 -j ACCEPT
-A FORWARD -o incusbr0 -j ACCEPT
-A FORWARD -j REJECT --reject-with icmp-host-prohibited`
	needIn, needOut, _ = ForwardNeedsFix(alreadyBefore, "incusbr0")
	if needIn || needOut {
		t.Fatalf("expected no fix needed when rules are before REJECT, got (%v, %v)", needIn, needOut)
	}

	afterReject := `-P FORWARD ACCEPT
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -i incusbr0 -j ACCEPT`
	needIn, needOut, _ = ForwardNeedsFix(afterReject, "incusbr0")
	if !needIn || !needOut {
		t.Fatalf("expected fix needed when -i is after REJECT, got (%v, %v)", needIn, needOut)
	}
}
