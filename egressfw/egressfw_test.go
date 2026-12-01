package egressfw

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestRuleset(t *testing.T) {
	rs := Ruleset(Config{UIDs: []uint32{10001, 10002}, DBUIDs: []uint32{10002}, LogGroup: 10}, []netip.Addr{netip.MustParseAddr("127.0.0.11"), netip.MustParseAddr("192.168.65.7"), netip.MustParseAddr("fd00::1")})
	for _, want := range []string{
		"delete table inet artex_egress",
		"meta skuid != { 10001, 10002 } accept",
		"log group 10",
		"meta skuid { 10002 } ip daddr @db4 tcp dport 5432 accept",
		`oifname "lo" accept`,
		"ip daddr { 192.168.65.7 } meta l4proto { tcp, udp } th dport 53 accept",
		"ip6 daddr { fd00::1 } meta l4proto { tcp, udp } th dport 53 accept",
		"ip daddr @allow4 accept",
		"ip6 daddr @allow6 accept",
		"reject with icmpx admin-prohibited",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "tcp reset") {
		t.Error("TCP is reset: a scanner would report unapproved ports as closed")
	}
	if strings.Contains(rs, "127.0.0.11") {
		t.Error("a loopback resolver is listed: loopback is already allowed")
	}
	// The reject rules come last.
	if strings.Index(rs, "@allow4") > strings.Index(rs, "reject with icmpx") {
		t.Error("the allowlist is checked after the reject")
	}
}

func TestNormalize(t *testing.T) {
	p := netip.MustParsePrefix
	v4, v6, skipped := Normalize([]netip.Prefix{
		p("203.0.113.10/32"), p("203.0.113.10/32"), p("198.51.100.0/24"), p("198.51.100.7/32"),
		p("10.0.0.0/8"), p("10.1.2.3/32"), p("::ffff:192.0.2.9/128"),
		p("0.0.0.0/0"), p("1.0.0.0/7"), p("127.0.0.1/32"), p("224.0.0.1/32"),
		p("2001:db8::/48"), p("2001:db8::1/128"), p("::/0"), p("2000::/3"),
	})
	want4 := []netip.Prefix{p("10.0.0.0/8"), p("192.0.2.9/32"), p("198.51.100.0/24"), p("203.0.113.10/32")}
	if !slices.Equal(v4, want4) {
		t.Errorf("v4 = %v, want %v", v4, want4)
	}
	if want6 := []netip.Prefix{p("2001:db8::/48")}; !slices.Equal(v6, want6) {
		t.Errorf("v6 = %v, want %v", v6, want6)
	}
	if len(skipped) != 6 {
		t.Errorf("skipped = %v, want the 6 broad, loopback or multicast prefixes", skipped)
	}
}

func TestSyncScript(t *testing.T) {
	p := netip.MustParsePrefix
	s := SyncScript([]netip.Prefix{p("203.0.113.10/32"), p("198.51.100.0/24")}, nil, []netip.Addr{netip.MustParseAddr("172.18.0.2")})
	want := "flush set inet artex_egress allow4\nflush set inet artex_egress allow6\nflush set inet artex_egress db4\n" +
		"add element inet artex_egress db4 { 172.18.0.2 }\n" +
		"add element inet artex_egress allow4 { 203.0.113.10, 198.51.100.0/24 }\n"
	if s != want {
		t.Errorf("script:\n%s\nwant:\n%s", s, want)
	}
	if empty := SyncScript(nil, nil, nil); strings.Contains(empty, "add element") {
		t.Errorf("empty allowlist adds elements: %s", empty)
	}
}

func TestResolvers(t *testing.T) {
	got := Resolvers("# c\nnameserver 127.0.0.11\nsearch x\nnameserver fe80::1%eth0\nnameserver bogus\noptions ndots:0\n")
	if len(got) != 2 || got[0].String() != "127.0.0.11" || got[1].String() != "fe80::1" {
		t.Errorf("Resolvers = %v", got)
	}
}

// The packet log comes after the loopback accept: loopback traffic (the RPC
// password of the Metasploit service, the proxies) is never copied.
func TestRulesetLogsAfterLoopback(t *testing.T) {
	rs := Ruleset(Config{UIDs: []uint32{10001}, LogGroup: 10}, nil)
	if strings.Index(rs, "log group 10") < strings.Index(rs, `oifname "lo" accept`) {
		t.Errorf("packet log before the loopback accept:\n%s", rs)
	}
	if strings.Contains(Ruleset(Config{UIDs: []uint32{10001}}, nil), "log group") {
		t.Error("log rule without a log group")
	}
}
