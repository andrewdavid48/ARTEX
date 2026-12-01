package intercept

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/protected"
)

// TargetNotApproved: a connection without a scope (the recording proxy) named
// a destination no task or conversation has an approved pin for.
const TargetNotApproved = "TARGET_NOT_APPROVED"

// anyPinStore is the scope-less pin lookup. The database store implements it;
// a store without it approves nothing.
type anyPinStore interface {
	AnyActivePin(host string, port int) (bool, error)
}

func (s dbTargetStore) AnyActivePin(host string, port int) (bool, error) {
	return s.d.AnyActiveTargetPin(host, port)
}

// CheckEgress decides whether a connection that carries no target scope may
// reach host:port. It is the egress gate of the recording proxy, through which
// the agents' shell tools, the browser and the probes send their HTTP(S): every
// page they load, every link a crawler follows and every redirect passes here
// before a connection is opened. It is default-deny:
//
//  1. the hardcoded protected-domain list (package protected) blocks;
//  2. a global asset block rule on the name, its canonical name or its
//     addresses blocks;
//  3. a configuration-derived or a holding stored exemption allows;
//  4. a recorded asset allows, and an address on the firewall's allowlist
//     (the resolved addresses of approved and asset names) allows;
//  5. an active pin of any task or conversation on the destination allows;
//  6. everything else is refused.
//
// The pin check cannot tell which session a proxied connection belongs to, so
// a destination approved in one task is reachable through the proxy from all
// of them. Every check fails closed.
func (i *Interceptor) CheckEgress(host string, port int) error {
	kind, h, ok := normalizeHost(host, true)
	if !ok {
		return &dialError{code: TargetGateUnavailable, target: host, reason: "the destination could not be read"}
	}
	t := Target{Kind: kind, Host: h, Port: port}
	if hit, ok := protected.Match(h); ok {
		return &dialError{code: TargetRuleBlocked, target: t.String(), reason: hit.Reason()}
	}
	if i == nil || i.targets == nil {
		return &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the target gate is not available"}
	}
	rules, err := i.targets.BlockRules(db.TargetScopeRef{})
	if err != nil {
		return &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the asset rules could not be read: " + err.Error()}
	}
	ex, err := i.loadExemptions()
	if err != nil {
		return &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the exemption list could not be read: " + err.Error()}
	}
	ct := &checkedTarget{Target: t}
	if kind != TargetDomain {
		ct.ips, ct.resolver, ct.resolvedAt = []string{h}, literalResolver, time.Now().UTC()
	}
	blocked := func() error {
		if rule, hit := blockRule(rules, ct); hit {
			return &dialError{code: TargetRuleBlocked, target: t.String(), reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
		}
		return nil
	}
	if err := blocked(); err != nil {
		return err
	}
	exempt := func(m map[string]bool) bool { return m[db.TargetKey(h, port)] || m[db.TargetKey(h, 0)] }
	if exempt(ex.derived) {
		return nil
	}
	if kind == TargetDomain {
		c := &targetCheck{i: i, ctx: context.Background(), tool: "proxy"}
		c.resolve(ct, false)
		if err := blocked(); err != nil {
			return err
		}
	}
	if exempt(ex.stored) && exemptionHolds(ct) {
		return nil
	}
	if i.isAsset(h) {
		return nil
	}
	if kind == TargetIP && i.inEgressAllowlist(h) {
		return nil
	}
	store, ok := i.targets.(anyPinStore)
	if !ok {
		return &dialError{code: TargetNotApproved, target: t.String(), reason: "no approved pin covers it"}
	}
	pinned, err := store.AnyActivePin(h, port)
	if err != nil {
		return &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the pins could not be read: " + err.Error()}
	}
	if !pinned {
		return &dialError{code: TargetNotApproved, target: t.String(),
			reason: "it is not an approved target; only destinations a human approved for a task or conversation are reachable"}
	}
	return nil
}

// SetEgressAllowlistCache stores the address allowlist of the last firewall
// rebuild for CheckEgress.
func (i *Interceptor) SetEgressAllowlistCache(prefixes []netip.Prefix) {
	cp := append([]netip.Prefix(nil), prefixes...)
	i.egressAllow.Store(&cp)
}

func (i *Interceptor) inEgressAllowlist(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	p := i.egressAllow.Load()
	if p == nil {
		return false
	}
	for _, pfx := range *p {
		if pfx.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}
