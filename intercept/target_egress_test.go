package intercept

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// egressStore adds the scope-less pin lookup to fakeStore: a pin of any scope.
type egressStore struct{ *fakeStore }

// It mirrors db.AnyActiveTargetPin: a pin on the host, or a CIDR pin that
// contains an IP literal.
func (s egressStore) AnyActivePin(host string, port int) (bool, error) {
	pins, err := s.ActivePins(db.TargetScopeRef{}, host, port)
	if err != nil || len(pins) > 0 {
		return len(pins) > 0, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, nil
	}
	for _, p := range s.pins {
		if pfx, err := netip.ParsePrefix(p.Host); err == nil && p.Status == db.TargetPinActive &&
			(p.Port == port || p.Port == 0) && pfx.Contains(addr) {
			return true, nil
		}
	}
	return false, nil
}

// cnameResolver adds canonical names to fakeResolver.
type cnameResolver struct {
	*fakeResolver
	cnames map[string]string
}

func (r cnameResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if c, ok := r.cnames[host]; ok {
		return c + ".", nil
	}
	return host + ".", nil
}

func newEgress(t *testing.T) (*gateFixture, cnameResolver) {
	g := newGate(t)
	g.ic.targets = egressStore{g.store}
	r := cnameResolver{fakeResolver: g.res, cnames: map[string]string{}}
	g.ic.SetResolver(r)
	return g, r
}

func egressCode(err error) string {
	if err == nil {
		return ""
	}
	code, ok := IsTargetBlocked(err)
	if !ok {
		return "not a gate error: " + err.Error()
	}
	return code
}

func TestCheckEgress(t *testing.T) {
	g, r := newEgress(t)
	g.res.set("customer.example", "203.0.113.10")
	g.res.set("approved.example", "203.0.113.20")
	g.res.set("alias.customer.example", "203.0.113.30")
	g.res.set("pypi.org", "151.101.0.223")
	r.cnames["alias.customer.example"] = "portal.agency.gov"
	g.store.pins = append(g.store.pins,
		&db.TargetPin{ID: 1, Host: "approved.example", Port: 443, Status: db.TargetPinActive},
		&db.TargetPin{ID: 2, Host: "198.51.100.0/24", Port: 0, Status: db.TargetPinActive},
		// A pin on a protected host never opens it.
		&db.TargetPin{ID: 3, Host: "www.gov.uk", Port: 443, Status: db.TargetPinActive},
		&db.TargetPin{ID: 4, Host: "alias.customer.example", Port: 443, Status: db.TargetPinActive},
	)
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}

	cases := []struct {
		host string
		port int
		want string
	}{
		// Protected domains, whatever is pinned or exempt; a customer page that
		// links to a .edu site is refused at the proxy.
		{"www.gov.uk", 443, TargetRuleBlocked},
		{"WWW.HARVARD.EDU.", 443, TargetRuleBlocked},
		{"army.mil", 80, TargetRuleBlocked},
		{"ec.europa.eu", 443, TargetRuleBlocked},
		// An approved alias whose canonical name is protected.
		{"alias.customer.example", 443, TargetRuleBlocked},
		// A global block rule.
		{"blocked.example", 443, TargetRuleBlocked},
		// Default deny: nothing approved it.
		{"customer.example", 443, TargetNotApproved},
		{"203.0.113.99", 80, TargetNotApproved},
		// Approved.
		{"approved.example", 443, ""},
		{"198.51.100.7", 8080, ""},
		{"pypi.org", 443, ""},
		// Pinned on another port only.
		{"approved.example", 8443, TargetNotApproved},
	}
	for _, c := range cases {
		if got := egressCode(g.ic.CheckEgress(c.host, c.port)); got != c.want {
			t.Errorf("CheckEgress(%s, %d) = %q, want %q", c.host, c.port, got, c.want)
		}
	}
}

func TestCheckEgressFailsClosed(t *testing.T) {
	// A store without the scope-less pin lookup approves nothing.
	g := newGate(t)
	g.res.set("customer.example", "203.0.113.10")
	g.store.pins = append(g.store.pins, &db.TargetPin{ID: 1, Host: "customer.example", Port: 443, Status: db.TargetPinActive})
	if got := egressCode(g.ic.CheckEgress("customer.example", 443)); got != TargetNotApproved {
		t.Errorf("store without AnyActivePin: %q, want %q", got, TargetNotApproved)
	}
	// Unreadable rules refuse the connection.
	g2, _ := newEgress(t)
	g2.store.fail["BlockRules"] = context.DeadlineExceeded
	if got := egressCode(g2.ic.CheckEgress("customer.example", 443)); got != TargetGateUnavailable {
		t.Errorf("rules unreadable: %q, want %q", got, TargetGateUnavailable)
	}
	// No interceptor: protected still blocks, everything else is refused.
	var none *Interceptor
	if got := egressCode(none.CheckEgress("nasa.gov", 443)); got != TargetRuleBlocked {
		t.Errorf("nil interceptor, protected: %q", got)
	}
	if got := egressCode(none.CheckEgress("customer.example", 443)); got != TargetGateUnavailable {
		t.Errorf("nil interceptor: %q", got)
	}
}

// A bare protected host name in a command is a declared target, and the gate
// blocks it even when the name is pinned and no rule is stored.
func TestGateBlocksBareProtectedHost(t *testing.T) {
	g := newGate(t)
	g.res.set("foo.gov", "192.0.2.1")
	g.store.pins = append(g.store.pins, &db.TargetPin{ID: 1, Host: "foo.gov", Port: 0, Status: db.TargetPinActive, PinnedIPs: []string{"192.0.2.1"}})
	for _, cmd := range []string{"nmap -sV foo.gov", "dig foo.gov", "echo x | nc foo.gov 443"} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		_, res := g.ic.CheckTargets(context.Background(), g.scope, "Bash", in)
		if res.Code != TargetRuleBlocked {
			t.Errorf("%q: code %q, want %q", cmd, res.Code, TargetRuleBlocked)
		}
	}
	// An ordinary bare name is still not a declared target.
	in, _ := json.Marshal(map[string]string{"command": "python3 run.py"})
	if reqs, res := g.ic.CheckTargets(context.Background(), g.scope, "Bash", in); res.Code != "" || len(reqs) != 0 {
		t.Errorf("plain command: reqs=%v res=%+v", reqs, res)
	}
}

// A customer name that aliases into a protected domain is blocked by the gate.
func TestGateBlocksProtectedCNAME(t *testing.T) {
	g, r := newEgress(t)
	g.res.set("portal.customer.example", "192.0.2.5")
	r.cnames["portal.customer.example"] = "www.ox.ac.uk"
	in, _ := json.Marshal(map[string]string{"url": "https://portal.customer.example/login"})
	if _, res := g.ic.CheckTargets(context.Background(), g.scope, "WebFetch", in); res.Code != TargetRuleBlocked {
		t.Errorf("CNAME into ac.uk: %+v, want %s", res, TargetRuleBlocked)
	}
}
