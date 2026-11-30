package intercept

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/protected"
)

// allPinStore lists every active pin of every scope. The database store
// implements it.
type allPinStore interface {
	AllActivePins() ([]*db.TargetPin, error)
}

func (s dbTargetStore) AllActivePins() ([]*db.TargetPin, error) {
	return s.d.ListActiveTargetPins()
}

// EgressAllowlist returns the addresses agent processes may reach directly,
// for the kernel egress firewall (package egressfw):
//
//   - every active pin of any task or conversation: an IP pin, a CIDR pin, and
//     for a name both the addresses a human approved and what it resolves to
//     now (a CDN moves);
//   - every exemption (derived and stored), at its public addresses;
//
// minus anything on the hardcoded protected-domain list: a pinned or exempt
// name that is protected, or whose canonical name is, contributes nothing.
// A name that does not resolve contributes its approved addresses only.
func (i *Interceptor) EgressAllowlist(ctx context.Context) ([]netip.Prefix, error) {
	if i == nil || i.targets == nil {
		return nil, errors.New("the target gate is not available")
	}
	store, ok := i.targets.(allPinStore)
	if !ok {
		return nil, errors.New("the target store cannot list pins")
	}
	pins, err := store.AllActivePins()
	if err != nil {
		return nil, err
	}
	stored, _, err := i.targets.Exemptions()
	if err != nil {
		return nil, err
	}

	var mu sync.Mutex
	var out []netip.Prefix
	add := func(ips ...string) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range ips {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
	// name allowlists a pinned or exempt name: the approved addresses and what
	// it resolves to now, unless it is protected, directly or through its
	// canonical name. public drops private and local answers (exemptions).
	name := func(host string, approved []string, public bool) {
		if _, hit := protected.Match(host); hit {
			return
		}
		if cname := i.resolve.canonicalName(ctx, host); cname != "" {
			if _, hit := protected.Match(cname); hit {
				log.Printf("[egressfw] %s aliases to protected %s: not allowlisted", host, cname)
				return
			}
		}
		add(approved...)
		res, err := i.resolve.lookup(ctx, host, false)
		if err != nil {
			return
		}
		for _, ip := range res.ips {
			if public && voidsExemption(ip) {
				continue
			}
			add(ip)
		}
	}

	var wg sync.WaitGroup
	for _, p := range pins {
		kind, host, ok := normalizeHost(p.Host, false)
		if !ok {
			continue
		}
		switch kind {
		case TargetIP:
			add(host)
		case TargetCIDR:
			if pfx, err := netip.ParsePrefix(host); err == nil {
				mu.Lock()
				out = append(out, pfx)
				mu.Unlock()
			}
		case TargetDomain:
			wg.Add(1)
			go func(h string, approved []string) { defer wg.Done(); name(h, approved, false) }(host, p.PinnedIPs)
		}
	}
	exempt := append(i.DerivedExemptions(), stored...)
	for _, e := range exempt {
		kind, host, ok := normalizeHost(e.Host, false)
		if !ok {
			continue
		}
		switch kind {
		case TargetIP:
			if !voidsExemption(host) {
				add(host)
			}
		case TargetDomain:
			wg.Add(1)
			go func(h string) { defer wg.Done(); name(h, nil, true) }(host)
		}
	}
	wg.Wait()
	return out, nil
}
