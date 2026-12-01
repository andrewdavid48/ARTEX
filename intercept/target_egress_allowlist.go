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

// assetHostLister lists every recorded asset host. The database store
// implements it.
type assetHostLister interface {
	ListAssetHosts() (names, ips []string, err error)
}

func (s dbTargetStore) ListAssetHosts() (names, ips []string, err error) {
	return s.d.ListAssetHosts()
}

// egressLookupLimit bounds the concurrent name lookups of one rebuild.
const egressLookupLimit = 16

// EgressAllowlist returns the addresses agent processes may reach directly,
// for the kernel egress firewall (package egressfw):
//
//   - every active pin of any task or conversation: an IP pin, a CIDR pin, and
//     for a name both the addresses a human approved and what it resolves to
//     now (a CDN moves);
//   - every exemption (derived and stored), at its public addresses;
//   - every recorded asset: its IP, and what its names resolve to now;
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
	sem := make(chan struct{}, egressLookupLimit)
	lookup := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f()
		}()
	}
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
			h, approved := host, p.PinnedIPs
			lookup(func() { name(h, approved, false) })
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
			h := host
			lookup(func() { name(h, nil, true) })
		}
	}
	if al, ok := i.targets.(assetHostLister); ok {
		names, ips, err := al.ListAssetHosts()
		if err != nil {
			wg.Wait()
			return nil, err
		}
		for _, ip := range ips {
			if _, host, ok := normalizeHost(ip, false); ok {
				add(host)
			}
		}
		for _, n := range names {
			if kind, host, ok := normalizeHost(n, false); ok && kind == TargetDomain && validHostname(host) {
				h := host
				lookup(func() { name(h, nil, false) })
			}
		}
	}
	wg.Wait()
	return out, nil
}
