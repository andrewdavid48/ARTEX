package intercept

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The built-in asset rules cannot be edited, disabled or deleted, and a
// startup restores any that a direct database write changed.
func TestBuiltinAssetRulesLocked(t *testing.T) {
	d := targetTestDB(t)
	rules, err := d.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	var builtin *db.AssetInterceptRule
	for n := range rules {
		if rules[n].Builtin {
			builtin = &rules[n]
			break
		}
	}
	if builtin == nil {
		t.Fatal("no built-in asset rule seeded")
	}
	if _, err := d.UpdateAssetInterceptRule(builtin.ID, "exact_domain", "x.example", "", false); !errors.Is(err, db.ErrBuiltinAssetRule) {
		t.Errorf("update built-in: %v, want ErrBuiltinAssetRule", err)
	}
	if err := d.ToggleAssetInterceptRule(builtin.ID, false); !errors.Is(err, db.ErrBuiltinAssetRule) {
		t.Errorf("toggle built-in: %v, want ErrBuiltinAssetRule", err)
	}
	if err := d.DeleteAssetInterceptRule(builtin.ID); !errors.Is(err, db.ErrBuiltinAssetRule) {
		t.Errorf("delete built-in: %v, want ErrBuiltinAssetRule", err)
	}
	// A user rule stays editable.
	user, err := d.CreateAssetInterceptRule("exact_domain", "user-rule.example", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleAssetInterceptRule(user.ID, false); err != nil {
		t.Errorf("toggle user rule: %v", err)
	}
	if err := d.DeleteAssetInterceptRule(user.ID); err != nil {
		t.Errorf("delete user rule: %v", err)
	}
	// Changed behind the API, restored on the next start.
	if _, err := d.Exec(`UPDATE asset_intercept_rules SET enabled=false WHERE id=$1`, builtin.ID); err != nil {
		t.Fatal(err)
	}
	dsn, _, _ := db.DSN()
	d2, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	var enabled bool
	if err := d2.QueryRow(`SELECT enabled FROM asset_intercept_rules WHERE id=$1`, builtin.ID).Scan(&enabled); err != nil || !enabled {
		t.Errorf("built-in rule after restart: enabled=%v err=%v, want enabled", enabled, err)
	}
}

// The target gate is on for every task and conversation and cannot be turned off.
func TestTargetGateAlwaysOn(t *testing.T) {
	d := targetTestDB(t)
	off := false
	task, err := d.CreateTaskWithOptions("gate", "always on", db.TaskCreateOptions{TargetGate: &off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if !task.TargetGate {
		t.Error("task created with target_gate=false has the gate off")
	}
	if _, err := d.Exec(`UPDATE tasks SET target_gate=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetTask(task.ID); err != nil || got == nil || !got.TargetGate {
		t.Errorf("task read after a direct write of false: %+v err=%v, want gate on", got, err)
	}
	if _, err := d.UpdateTask(task.ID, db.TaskPatch{TargetGate: &off}); !errors.Is(err, db.ErrTargetGateAlwaysOn) {
		t.Errorf("UpdateTask gate off: %v, want ErrTargetGateAlwaysOn", err)
	}
	c, err := d.CreateConversationGated("chat", "gate", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })
	if !c.TargetGate {
		t.Error("conversation created with target_gate=false has the gate off")
	}
	if _, err := d.UpdateConversation(c.ID, db.ConversationPatch{TargetGate: &off}); !errors.Is(err, db.ErrTargetGateAlwaysOn) {
		t.Errorf("UpdateConversation gate off: %v, want ErrTargetGateAlwaysOn", err)
	}
}

// The recording proxy's egress gate against the real store: only a pinned
// destination of some task passes, a CIDR pin covers its addresses, and a
// protected host stays blocked even when pinned.
func TestCheckEgressPG(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	r := newFakeResolver()
	r.set("pinned.example", "203.0.113.10")
	r.set("other.example", "203.0.113.11")
	r.set("www.gov.uk", "192.0.2.80")
	ic.SetResolver(r)
	task, err := d.CreateTaskWithOptions("egress", "pins", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	for _, p := range []struct {
		host string
		port int
	}{{"pinned.example", 443}, {"198.51.100.0/24", 0}, {"www.gov.uk", 0}} {
		if _, err := d.Exec(`INSERT INTO target_pins(task_id, host, port) VALUES ($1, $2, $3)`, task.ID, p.host, p.port); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		host string
		port int
		want string
	}{
		{"pinned.example", 443, ""},
		{"198.51.100.9", 80, ""},
		{"other.example", 443, TargetNotApproved},
		{"pinned.example", 80, TargetNotApproved},
		{"www.gov.uk", 443, TargetRuleBlocked},
		{"cs.stanford.edu", 443, TargetRuleBlocked},
	}
	for _, c := range cases {
		if got := egressCode(ic.CheckEgress(c.host, c.port)); got != c.want {
			t.Errorf("CheckEgress(%s, %d) = %q, want %q", c.host, c.port, got, c.want)
		}
	}
}
