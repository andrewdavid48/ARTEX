package intercept

import (
	"context"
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
