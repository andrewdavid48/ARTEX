package egressfw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrUnsupported is returned where the firewall cannot exist: off Linux.
var ErrUnsupported = errors.New("the agent egress firewall needs Linux with nftables")

// Firewall is an installed table. Its methods are safe for concurrent use.
type Firewall struct {
	cfg Config
	mu  sync.Mutex
	// last is the script of the last successful Sync, so an unchanged
	// allowlist costs no nft call.
	last string
}

// run feeds script to `nft -f -`.
func run(script string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "nft", append(args, "-f", "-")...)
	c.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// Install creates (or recreates) the table with an empty allowlist: from here
// on the filtered users reach loopback and DNS only, until Sync adds approved
// addresses.
func Install(cfg Config) (*Firewall, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupported
	}
	if len(cfg.UIDs) == 0 || slices.Contains(cfg.UIDs, 0) || slices.Contains(cfg.DBUIDs, 0) {
		return nil, errors.New("the agent egress firewall needs at least one uid, and cannot filter uid 0")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("%w: nft not found: %v", ErrUnsupported, err)
	}
	conf, _ := os.ReadFile("/etc/resolv.conf")
	if err := run(Ruleset(cfg, Resolvers(string(conf)))); err != nil {
		return nil, fmt.Errorf("install the agent egress firewall (the container needs NET_ADMIN): %w", err)
	}
	return &Firewall{cfg: cfg}, nil
}

// Sync replaces the allowlist with prefixes, and the database set with db. It
// returns the prefixes it left out (too broad, loopback, ...).
func (f *Firewall) Sync(prefixes []netip.Prefix, db []netip.Addr) (skipped []netip.Prefix, err error) {
	v4, v6, skipped := Normalize(prefixes)
	script := SyncScript(v4, v6, db)
	f.mu.Lock()
	defer f.mu.Unlock()
	if script == f.last {
		return skipped, nil
	}
	if err := run(script); err != nil {
		return skipped, err
	}
	f.last = script
	return skipped, nil
}

// Check reports whether the table is still installed with its chain.
func (f *Firewall) Check() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-n", "list", "chain", "inet", Table, "out").CombinedOutput()
	if err != nil {
		return fmt.Errorf("the agent egress firewall is not installed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for _, u := range f.cfg.UIDs {
		if !strings.Contains(string(out), fmt.Sprint(u)) {
			return fmt.Errorf("the agent egress firewall chain does not filter uid %d", u)
		}
	}
	return nil
}

// Config is what the firewall was installed with.
func (f *Firewall) Config() Config { return f.cfg }
