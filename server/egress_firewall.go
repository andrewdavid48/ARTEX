package server

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egressfw"
)

// egressResyncInterval is how often the agent egress firewall's allowlist is
// rebuilt even when no approval changed: approved names are resolved again,
// so a target that moved (CDN, failover) keeps working and a pin revoked by a
// task deletion drops out.
const egressResyncInterval = 15 * time.Second

// egressSyncTimeout bounds one rebuild: the resolution of every approved name
// and the nft transaction.
const egressSyncTimeout = 10 * time.Second

// InstallEgressFirewall installs the kernel egress firewall for the executor
// (package egressfw) with an empty allowlist. It runs before the isolation
// self-test, which checks it; the manager fills the allowlist once the stores
// are open (Manager.StartEgressFirewall).
func InstallEgressFirewall(p ExecPrivilege) (*egressfw.Firewall, error) {
	if !p.Enabled {
		return nil, errors.New("agent processes run with the server's identity, so there is no executor uid to filter")
	}
	return egressfw.Install(p.UID)
}

// egressState is the manager's handle on the firewall.
type egressState struct {
	mu sync.Mutex // serialises rebuilds
	fw *egressfw.Firewall
}

// StartEgressFirewall fills the firewall's allowlist from the approved targets
// now, again on every approval, revocation and exemption change, and every
// egressResyncInterval until ctx ends. A nil fw (no firewall: not Linux, or a
// development start without isolation) does nothing.
func (m *Manager) StartEgressFirewall(ctx context.Context, fw *egressfw.Firewall) {
	if fw == nil {
		log.Printf("[egressfw] agent egress firewall not installed: tools that bypass the recording proxy are not held to approved targets")
		return
	}
	m.egress.fw = fw
	m.interceptor.SetTargetsChangedHook(func() { m.syncEgress(context.Background()) })
	m.syncEgress(ctx)
	go func() {
		t := time.NewTicker(egressResyncInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := fw.Check(); err != nil {
					log.Printf("[egressfw] %v; reinstalling", err)
					nfw, ierr := egressfw.Install(fw.UID())
					if ierr != nil {
						log.Printf("[egressfw] reinstall failed: %v", ierr)
						continue
					}
					m.egress.mu.Lock()
					m.egress.fw = nfw
					m.egress.mu.Unlock()
				}
				m.syncEgress(ctx)
			}
		}
	}()
}

// syncEgress rebuilds the allowlist. A failed read keeps the previous
// allowlist; the next tick tries again.
func (m *Manager) syncEgress(ctx context.Context) {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	fw := m.egress.fw
	if fw == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, egressSyncTimeout)
	defer cancel()
	allow, err := m.interceptor.EgressAllowlist(ctx)
	if err != nil {
		log.Printf("[egressfw] build allowlist: %v (previous allowlist kept)", err)
		return
	}
	skipped, err := fw.Sync(allow)
	if err != nil {
		log.Printf("[egressfw] apply allowlist: %v (previous allowlist kept)", err)
		return
	}
	for _, p := range skipped {
		log.Printf("[egressfw] approved range %s not allowlisted: too broad, loopback or multicast", p)
	}
}
