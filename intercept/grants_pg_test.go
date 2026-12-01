package intercept

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The Metasploit rules of an earlier version migrate to the current set: the
// v1 deny rule becomes DoS only, the v2 combined scanner rule is replaced by
// the split rules, and fuzzers and evasion ask.
func TestMetasploitRuleMigration(t *testing.T) {
	d := targetTestDB(t)
	clean := func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name LIKE '[built-in] Metasploit:%'`)
		for _, v := range []string{"v1", "v2", "v3"} {
			_ = d.SetSetting("intercept_metasploit_rules_"+v, "")
		}
	}
	t.Cleanup(clean)
	clean()
	insert := func(name, pattern, action string) {
		if _, err := d.Exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, 60, 'tool_input', 'regex', $2, $3, '', false, 60, 'deny')`, name, pattern, action); err != nil {
			t.Fatal(err)
		}
	}
	insert("[built-in] Metasploit: denial of service, fuzzers, evasion", `"module"\s*:\s*"(?:auxiliary/(?:dos|fuzzers)/|evasion/)`, "deny")
	insert("[built-in] Metasploit: scanners that write, log in or execute", `"module"\s*:\s*"auxiliary/scanner/[^"]*(?:put|upload|webdav|delete|writ|login|brute|exec|command|cmd|rce)`, "ask")
	_ = d.SetSetting("intercept_metasploit_rules_v1", "done")
	_ = d.SetSetting("intercept_metasploit_rules_v2", "done")

	dsn, _, _ := db.DSN()
	d2, err := db.Open(dsn) // runs the seed
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	rows, err := d2.Query(`SELECT name, action FROM intercept_rules WHERE name LIKE '[built-in] Metasploit:%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rows.Next() {
		var n, a string
		_ = rows.Scan(&n, &a)
		got[n] = a
	}
	rows.Close()
	for _, r := range db.MetasploitRules {
		if got[r.Name] != r.Action {
			t.Errorf("%s: %q, want %q", r.Name, got[r.Name], r.Action)
		}
	}
	if len(got) != len(db.MetasploitRules) {
		t.Errorf("rules after migration: %v", got)
	}
}

// An operator's edit of an old rule survives the migration.
func TestMetasploitRuleMigrationKeepsEdits(t *testing.T) {
	d := targetTestDB(t)
	clean := func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name LIKE '[built-in] Metasploit:%'`)
		for _, v := range []string{"v1", "v2", "v3"} {
			_ = d.SetSetting("intercept_metasploit_rules_"+v, "")
		}
	}
	t.Cleanup(clean)
	clean()
	if _, err := d.Exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ('[built-in] Metasploit: denial of service, fuzzers, evasion', true, 100, 'tool_input', 'regex', 'edited', 'deny', '', false, 60, 'deny')`); err != nil {
		t.Fatal(err)
	}
	_ = d.SetSetting("intercept_metasploit_rules_v1", "done")
	dsn, _, _ := db.DSN()
	d2, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	var pattern string
	if err := d2.QueryRow(`SELECT pattern FROM intercept_rules WHERE name='[built-in] Metasploit: denial of service, fuzzers, evasion'`).Scan(&pattern); err != nil || pattern != "edited" {
		t.Errorf("edited rule: %q, %v", pattern, err)
	}
	var n int
	_ = d2.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name='[built-in] Metasploit: denial of service'`).Scan(&n)
	if n != 0 {
		t.Error("a second DoS deny rule was added next to the edited one")
	}
}

func TestInterceptGrantStore(t *testing.T) {
	d := targetTestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_grants WHERE subject LIKE 'host:grant-test%'`) })
	if g, err := d.ActiveInterceptGrant(901, "host:grant-test.example"); err != nil || g != nil {
		t.Fatalf("before: %+v %v", g, err)
	}
	if err := d.UpsertInterceptGrant(901, "host:grant-test.example", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	g, err := d.ActiveInterceptGrant(901, "host:grant-test.example")
	if err != nil || g == nil || g.GrantedBy != "operator" || time.Until(g.ExpiresAt) < 50*time.Minute {
		t.Fatalf("after: %+v %v", g, err)
	}
	if err := d.UpsertInterceptGrant(901, "host:grant-test.example", "operator", -time.Minute); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.ActiveInterceptGrant(901, "host:grant-test.example"); g != nil {
		t.Errorf("expired grant still active: %+v", g)
	}
}
