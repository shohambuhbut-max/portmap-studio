package collector

import (
	"testing"

	"adviceportmap/internal/models"
)

func TestSanitizePortDescription(t *testing.T) {
	got := SanitizePortDescription("  Rhodium\tRPZ8641VDL-Z37\r\n  (.52)  ")
	want := "Rhodium RPZ8641VDL-Z37 (.52)"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	long := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABBBBBB"
	if len(SanitizePortDescription(long)) != 64 {
		t.Fatalf("expected 64-char truncation, got %d", len(SanitizePortDescription(long)))
	}
}

func TestInterfaceCLICandidates(t *testing.T) {
	cands := interfaceCLICandidates("GigabitEthernet 1/3", 3)
	if len(cands) < 4 {
		t.Fatalf("expected >=4 candidates, got %v", cands)
	}
	if cands[0] != "GigabitEthernet 1/3" {
		t.Fatalf("expected original port name first, got %q", cands[0])
	}
}

func TestSNMPWriteCommunitySelection(t *testing.T) {
	if c := snmpWriteCommunity(models.SwitchTarget{SNMPCommunity: "public"}); c != "private" {
		t.Fatalf("expected default private, got %q", c)
	}
	if c := snmpWriteCommunity(models.SwitchTarget{SNMPCommunity: "public", SNMPWriteCommunity: "secWrite"}); c != "secWrite" {
		t.Fatalf("expected explicit write community, got %q", c)
	}
	if c := snmpWriteCommunity(models.SwitchTarget{SNMPCommunity: "siteCustom"}); c != "siteCustom" {
		t.Fatalf("expected custom community fallback, got %q", c)
	}
}
