package topology

import (
	"testing"

	"adviceportmap/internal/demo"
)

func TestBuildTopologyFromDemo(t *testing.T) {
	sum := demo.BuildDemoSummary()
	g := Build(sum)

	if g.Stats.SwitchNodes != 3 {
		t.Fatalf("expected 3 switch nodes, got %d", g.Stats.SwitchNodes)
	}
	// External firewall FG-100F-CORE should be discovered via LLDP as a Core node!
	if g.Stats.ExternalNodes != 1 {
		t.Fatalf("expected 1 external core node (FG-100F-CORE), got %d", g.Stats.ExternalNodes)
	}
	// Links: FG-100F <-> CORE-01, CORE-01 <-> FL2 (deduplicated!), CORE-01 <-> GATE (deduplicated!) = 3 uplink edges
	if g.Stats.SwitchLinks != 3 {
		t.Fatalf("expected 3 deduplicated switch uplink edges, got %d: %+v", g.Stats.SwitchLinks, g.Links)
	}
	if g.Stats.DeviceNodes < 20 {
		t.Fatalf("expected >= 20 access device nodes, got %d", g.Stats.DeviceNodes)
	}
}
