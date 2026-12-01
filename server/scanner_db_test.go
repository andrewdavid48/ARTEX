package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScannerDBSeedAndSwap(t *testing.T) {
	baked, base := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(baked, "trivy", "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baked, "trivy", "db", "trivy.db"), []byte("baked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := seedScannerDB(base, baked, "trivy"); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		b, err := os.ReadFile(filepath.Join(base, "trivy", "db", "trivy.db"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := read(); got != "baked" {
		t.Fatalf("seeded db = %q", got)
	}
	if fi, _ := os.Stat(filepath.Join(base, "trivy", "db", "trivy.db")); fi.Mode().Perm() != 0o644 {
		t.Errorf("seeded file mode %v, want 0644", fi.Mode().Perm())
	}
	// A baked generation is stale: the first check refreshes it.
	if _, ok := generationAge(base, "trivy", time.Now()); ok {
		t.Error("a baked generation reports an age")
	}
	// A second seed leaves an existing generation alone.
	if err := os.WriteFile(filepath.Join(baked, "trivy", "db", "trivy.db"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := seedScannerDB(base, baked, "trivy"); err != nil || read() != "baked" {
		t.Fatalf("re-seed replaced the generation: %v %q", err, read())
	}
	// A new generation swaps in and the old one is removed.
	now := time.Now().UTC()
	gen := filepath.Join(base, "trivy."+now.Format(genStamp))
	if err := os.MkdirAll(filepath.Join(gen, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gen, "db", "trivy.db"), []byte("fresh"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := swapGeneration(base, "trivy", gen); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "fresh" {
		t.Fatalf("after swap db = %q", got)
	}
	if _, err := os.Stat(filepath.Join(base, "trivy.baked")); !os.IsNotExist(err) {
		t.Errorf("old generation kept: %v", err)
	}
	if age, ok := generationAge(base, "trivy", now.Add(3*time.Hour)); !ok || age < 2*time.Hour || age > 4*time.Hour {
		t.Errorf("generation age = %v, %v; want about 3h", age, ok)
	}
}

func TestScannerDBEnv(t *testing.T) {
	env := scannerDBEnv("/data")
	if env["TRIVY_CACHE_DIR"] != "/data/scanner-db/trivy" || env["GRYPE_DB_CACHE_DIR"] != "/data/scanner-db/grype" {
		t.Errorf("paths: %v", env)
	}
	if env["TRIVY_SKIP_DB_UPDATE"] != "true" || env["GRYPE_DB_AUTO_UPDATE"] != "false" {
		t.Errorf("agent scans must never download: %v", env)
	}
	for _, n := range ScannerDBEnvNames {
		if !executorEnvAllowed(n) {
			t.Errorf("%s does not cross to agent processes", n)
		}
	}
	// The server's own refresh drops the agent switches.
	t.Setenv("TRIVY_SKIP_DB_UPDATE", "true")
	t.Setenv("GRYPE_DB_CACHE_DIR", "/elsewhere")
	for _, kv := range scannerToolEnv() {
		if strings.HasPrefix(kv, "TRIVY_SKIP_DB_UPDATE=") || strings.HasPrefix(kv, "GRYPE_DB_CACHE_DIR=") {
			t.Errorf("refresh environment keeps %s", kv)
		}
	}
}

func TestPcapPruneAndArgs(t *testing.T) {
	dir := t.TempDir()
	old, fresh := filepath.Join(dir, "egress.pcap3"), filepath.Join(dir, "egress.pcap4")
	for _, f := range []string{old, fresh} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if err := os.Chtimes(old, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	prunePcaps(dir, now)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("a pcap older than 7 days was kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a fresh pcap was removed")
	}
	args := strings.Join(pcapArgs("/d"), " ")
	for _, want := range []string{"-i nflog:10", "-C 100", "-W 20", "-Z root", "-w /d/egress.pcap", "-U"} {
		if !strings.Contains(args, want) {
			t.Errorf("tcpdump args %q lack %q", args, want)
		}
	}
}
