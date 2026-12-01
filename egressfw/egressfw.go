// Package egressfw is the kernel egress firewall of agent processes. Agent
// shell tools run as the executor uid; this package installs an nftables table
// that lets that uid reach only loopback, the container's DNS resolvers and an
// allowlist of addresses, and rejects everything else with an ICMP
// "administratively prohibited": a client fails at once ("No route to host"),
// and a scanner reports the port as filtered, never as closed. Tools that ignore the
// recording proxy (nmap, raw DNS, UDP, custom sockets) are therefore held to
// the approved targets too. The server (root) is not filtered: its own traffic
// goes through the target gate and the recording proxy.
//
// The executor has no capabilities, so it can neither read nor change the
// table. The allowlist is replaced atomically by Sync.
package egressfw

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Table is the nftables table the firewall owns (family inet).
const Table = "artex_egress"

// minBits4 and minBits6 bound how broad an allowlisted prefix may be: an
// approved range wider than this is left out (and reported), so one mistaken
// approval cannot open the whole internet.
const (
	minBits4 = 8
	minBits6 = 32
)

// Config is what the table filters.
type Config struct {
	// UIDs are the filtered users: the agent executor, and the Metasploit
	// service when it runs in the same network namespace.
	UIDs []uint32
	// DBUIDs may also reach the addresses in the db4 set on TCP 5432 (the
	// Metasploit service's own database); Sync fills the set.
	DBUIDs []uint32
	// LogGroup, when not 0, copies every packet of the filtered users that
	// leaves through a non-loopback interface to this nflog group, before it is
	// accepted or rejected: the packet capture reads it (cmd: tcpdump -i
	// nflog:<group>).
	LogGroup int
}

func uidSet(uids []uint32) string {
	s := make([]string, len(uids))
	for n, u := range uids {
		s[n] = fmt.Sprint(u)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// Ruleset returns the nft script that (re)creates the table. Resolvers outside
// loopback are allowed for DNS only. The sets start empty.
func Ruleset(cfg Config, resolvers []netip.Addr) string {
	var dns4, dns6 []string
	for _, r := range resolvers {
		r = r.Unmap()
		if r.IsLoopback() || !r.IsValid() {
			continue
		}
		if r.Is4() {
			dns4 = append(dns4, r.String())
		} else {
			dns6 = append(dns6, r.String())
		}
	}
	var b strings.Builder
	// Create first so the delete never fails, then recreate: one transaction.
	fmt.Fprintf(&b, "table inet %s {}\ndelete table inet %s\n", Table, Table)
	fmt.Fprintf(&b, "table inet %s {\n", Table)
	b.WriteString("  set allow4 { type ipv4_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set allow6 { type ipv6_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set db4 { type ipv4_addr; }\n")
	b.WriteString("  chain out {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
	fmt.Fprintf(&b, "    meta skuid != %s accept\n", uidSet(cfg.UIDs))
	b.WriteString("    oifname \"lo\" accept\n")
	if cfg.LogGroup > 0 {
		fmt.Fprintf(&b, "    log group %d\n", cfg.LogGroup)
	}
	if len(dns4) > 0 {
		fmt.Fprintf(&b, "    ip daddr { %s } meta l4proto { tcp, udp } th dport 53 accept\n", strings.Join(dns4, ", "))
	}
	if len(dns6) > 0 {
		fmt.Fprintf(&b, "    ip6 daddr { %s } meta l4proto { tcp, udp } th dport 53 accept\n", strings.Join(dns6, ", "))
	}
	if len(cfg.DBUIDs) > 0 {
		fmt.Fprintf(&b, "    meta skuid %s ip daddr @db4 tcp dport 5432 accept\n", uidSet(cfg.DBUIDs))
	}
	b.WriteString("    ip daddr @allow4 accept\n")
	b.WriteString("    ip6 daddr @allow6 accept\n")
	b.WriteString("    reject with icmpx admin-prohibited\n")
	b.WriteString("  }\n}\n")
	return b.String()
}

// Normalize returns the allowlist as sorted, deduplicated prefixes with every
// prefix contained in another removed, split by family. Invalid, unspecified,
// loopback and multicast prefixes, and prefixes broader than the minimum, are
// dropped and returned in skipped.
func Normalize(in []netip.Prefix) (v4, v6, skipped []netip.Prefix) {
	var all []netip.Prefix
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		a := p.Addr()
		min := minBits6
		if a.Is4() {
			min = minBits4
		}
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || p.Bits() < min {
			skipped = append(skipped, p)
			continue
		}
		all = append(all, p)
	}
	slices.SortFunc(all, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	var out []netip.Prefix
	for _, p := range all {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue // equal to, or inside, the previous (broader or equal) prefix
		}
		out = append(out, p)
	}
	for _, p := range out {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6, skipped
}

// SyncScript returns the nft script that replaces both allowlist sets in one
// transaction.
func SyncScript(v4, v6 []netip.Prefix, db []netip.Addr) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s allow4\nflush set inet %s allow6\nflush set inet %s db4\n", Table, Table, Table)
	var dbs []string
	for _, a := range db {
		if a = a.Unmap(); a.Is4() && !slices.Contains(dbs, a.String()) {
			dbs = append(dbs, a.String())
		}
	}
	if len(dbs) > 0 {
		fmt.Fprintf(&b, "add element inet %s db4 { %s }\n", Table, strings.Join(dbs, ", "))
	}
	add := func(set string, ps []netip.Prefix) {
		if len(ps) == 0 {
			return
		}
		el := make([]string, len(ps))
		for n, p := range ps {
			if p.IsSingleIP() {
				el[n] = p.Addr().String()
			} else {
				el[n] = p.String()
			}
		}
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set, strings.Join(el, ", "))
	}
	add("allow4", v4)
	add("allow6", v6)
	return b.String()
}

// Resolvers reads the nameserver lines of a resolv.conf.
func Resolvers(resolvConf string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(resolvConf, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a.WithZone(""))
			}
		}
	}
	return out
}
