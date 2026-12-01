package intercept

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// allPins adds the all-scope pin listing to egressStore.
type allPins struct{ egressStore }

func (s allPins) AllActivePins() ([]*db.TargetPin, error) {
	var out []*db.TargetPin
	for _, p := range s.pins {
		if p.Status == db.TargetPinActive {
			out = append(out, p)
		}
	}
	return out, nil
}

func TestEgressAllowlist(t *testing.T) {
	g, r := newEgress(t)
	g.ic.targets = allPins{egressStore{g.store}}
	g.res.set("app.customer.example", "203.0.113.20", "203.0.113.21") // moved: .21 is new
	g.res.set("www.gov.uk", "192.0.2.80")
	g.res.set("alias.customer.example", "192.0.2.90")
	r.cnames["alias.customer.example"] = "portal.agency.gov"
	g.res.set("pypi.org", "151.101.0.223", "10.9.9.9") // a private answer is never exempt
	g.store.pins = append(g.store.pins,
		&db.TargetPin{ID: 1, Host: "app.customer.example", Port: 443, Status: db.TargetPinActive, PinnedIPs: []string{"203.0.113.20"}},
		&db.TargetPin{ID: 2, Host: "198.51.100.0/24", Status: db.TargetPinActive},
		&db.TargetPin{ID: 3, Host: "10.20.30.40", Status: db.TargetPinActive}, // an internal target a human approved
		&db.TargetPin{ID: 4, Host: "www.gov.uk", Port: 443, Status: db.TargetPinActive, PinnedIPs: []string{"192.0.2.80"}},
		&db.TargetPin{ID: 5, Host: "alias.customer.example", Status: db.TargetPinActive, PinnedIPs: []string{"192.0.2.90"}},
		&db.TargetPin{ID: 6, Host: "revoked.example", Status: db.TargetPinRevoked, PinnedIPs: []string{"192.0.2.66"}},
	)
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}

	got, err := g.ic.EgressAllowlist(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	slices.Sort(s)
	s = slices.Compact(s)
	want := []string{"10.20.30.40/32", "151.101.0.223/32", "198.51.100.0/24", "203.0.113.20/32", "203.0.113.21/32"}
	if !slices.Equal(s, want) {
		t.Errorf("allowlist = %v, want %v", s, want)
	}
	for _, bad := range []string{"192.0.2.80", "192.0.2.90", "192.0.2.66", "10.9.9.9"} {
		if slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(bad)) }) {
			t.Errorf("%s is allowlisted", bad)
		}
	}
}

// assetStoreFake adds recorded assets to allPins.
type assetStoreFake struct {
	allPins
	names, ips []string
}

func (s assetStoreFake) AssetHostKnown(host string) (bool, error) {
	return slices.Contains(s.names, host) || slices.Contains(s.ips, host), nil
}

func (s assetStoreFake) ListAssetHosts() ([]string, []string, error) { return s.names, s.ips, nil }

// A recorded asset passes the gate and the proxy without a pin and is on the
// firewall allowlist; a protected name stays blocked even when it is an asset.
func TestAssetsPassWithoutPin(t *testing.T) {
	g := newGate(t)
	g.ic.targets = assetStoreFake{allPins: allPins{egressStore{g.store}},
		names: []string{"api.customer.example", "portal.agency.gov"}, ips: []string{"203.0.113.50"}}
	g.res.set("api.customer.example", "203.0.113.40")
	g.res.set("portal.agency.gov", "192.0.2.10")
	g.res.set("other.example", "203.0.113.41")

	in, _ := json.Marshal(map[string]string{"url": "https://api.customer.example/graphql"})
	if reqs, res := g.ic.CheckTargets(context.Background(), g.scope, "WebFetch", in); res.Code != "" || len(reqs) != 0 {
		t.Errorf("asset via the gate: reqs=%v res=%+v, want it to pass", reqs, res)
	}
	in, _ = json.Marshal(map[string]string{"command": "curl -s http://203.0.113.50/"})
	if reqs, res := g.ic.CheckTargets(context.Background(), g.scope, "Bash", in); res.Code != "" || len(reqs) != 0 {
		t.Errorf("IP asset via the gate: reqs=%v res=%+v, want it to pass", reqs, res)
	}
	in, _ = json.Marshal(map[string]string{"url": "https://other.example/"})
	if reqs, _ := g.ic.CheckTargets(context.Background(), g.scope, "WebFetch", in); len(reqs) != 1 {
		t.Errorf("not an asset: %d requests, want 1", len(reqs))
	}
	in, _ = json.Marshal(map[string]string{"url": "https://portal.agency.gov/"})
	if _, res := g.ic.CheckTargets(context.Background(), g.scope, "WebFetch", in); res.Code != TargetRuleBlocked {
		t.Errorf("protected asset: %+v, want blocked", res)
	}
	if err := g.ic.CheckEgress("api.customer.example", 443); err != nil {
		t.Errorf("asset via the proxy: %v", err)
	}
	if code := egressCode(g.ic.CheckEgress("portal.agency.gov", 443)); code != TargetRuleBlocked {
		t.Errorf("protected asset via the proxy: %q", code)
	}
	allow, err := g.ic.EgressAllowlist(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	has := func(ip string) bool {
		return slices.ContainsFunc(allow, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(ip)) })
	}
	if !has("203.0.113.40") || !has("203.0.113.50") || has("192.0.2.10") || has("203.0.113.41") {
		t.Errorf("allowlist = %v", allow)
	}
}

// RHOSTS of a metasploit call are declared targets, bare names included; a
// protected name there is blocked.
func TestMetasploitTargets(t *testing.T) {
	got := metasploitTargets([]byte(`{"action":"run","module":"auxiliary/scanner/x","options":{"RHOSTS":"api.example.com, 203.0.113.5 198.51.100.0/24","RPORT":"8443"}}`))
	want := []Target{{Kind: TargetDomain, Host: "api.example.com", Port: 8443}, {Kind: TargetIP, Host: "203.0.113.5", Port: 8443}, {Kind: TargetCIDR, Host: "198.51.100.0/24"}}
	if !slices.Equal(got, want) {
		t.Errorf("targets = %+v", got)
	}
	g := newGate(t)
	g.res.set("army.mil", "192.0.2.1")
	in := []byte(`{"action":"run","module":"auxiliary/scanner/x","options":{"RHOSTS":"army.mil"}}`)
	if _, res := g.ic.CheckTargets(context.Background(), g.scope, "metasploit", in); res.Code != TargetRuleBlocked {
		t.Errorf("protected RHOSTS: %+v", res)
	}
	g.res.set("unapproved.example", "203.0.113.9")
	in = []byte(`{"action":"run","module":"auxiliary/scanner/x","options":{"RHOSTS":"unapproved.example"}}`)
	if reqs, _ := g.ic.CheckTargets(context.Background(), g.scope, "metasploit", in); len(reqs) != 1 {
		t.Errorf("unapproved RHOSTS: %d requests, want 1", len(reqs))
	}
}
