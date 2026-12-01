//go:build linux

package egressfw

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestFirewallLinux installs the real table and checks it from an
// unprivileged uid. It changes the network namespace's firewall, so it runs
// only when ARTEX_EGRESSFW_IT=1, as root, with nft (CI container with
// NET_ADMIN).
func TestFirewallLinux(t *testing.T) {
	if os.Getenv("ARTEX_EGRESSFW_IT") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_EGRESSFW_IT=1 and run as root with NET_ADMIN")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	const uid = 65534
	fw, err := Install(Config{UIDs: []uint32{uid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", Table).Run() })
	if err := fw.Check(); err != nil {
		t.Fatal(err)
	}
	as := func(uid uint32, script string) (string, int) {
		c := exec.Command("timeout", "3", "bash", "-c", script)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		err := c.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return out.String(), code
	}
	gw := defaultGateway(t)
	dial := "exec 3<>/dev/tcp/" + gw + "/9"
	// The firewall's reject: an ICMP admin-prohibited answer, which a client
	// reads as no route to the host.
	rejected := func(out string) bool { return strings.Contains(out, "No route to host") }
	if out, _ := as(uid, dial); !rejected(out) {
		t.Errorf("unapproved address: %q, want an immediate refusal", out)
	}
	if out, code := as(uid, "nft delete table inet "+Table); code == 0 {
		t.Errorf("the filtered uid removed the table: %q", out)
	}
	if err := fw.Check(); err != nil {
		t.Fatalf("after the removal attempt: %v", err)
	}
	// Approved: the packet leaves (the gateway answers or ignores port 9, but
	// the firewall no longer rejects it).
	if _, err := fw.Sync([]netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(gw), 32)}, nil); err != nil {
		t.Fatal(err)
	}
	if out, _ := as(uid, dial); rejected(out) {
		t.Errorf("approved range still refused: %q", out)
	}
	// Revoked again.
	if _, err := fw.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	if out, _ := as(uid, dial); !rejected(out) {
		t.Errorf("after revocation: %q, want a refusal", out)
	}
	// Root is not filtered.
	if out, _ := as(0, dial); rejected(out) {
		t.Errorf("root refused: %q", out)
	}
}

// defaultGateway reads the IPv4 default gateway from /proc/net/route: a real
// non-local address the test can dial.
func defaultGateway(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		t.Skip(err)
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == "00000000" {
			v, err := strconv.ParseUint(f[2], 16, 32)
			if err == nil && v != 0 {
				return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}).String()
			}
		}
	}
	t.Skip("no IPv4 default gateway")
	return ""
}
