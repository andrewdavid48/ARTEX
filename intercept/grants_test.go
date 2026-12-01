package intercept

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type fakeGrants struct {
	mu       sync.Mutex
	grants   map[string]*db.InterceptGrant
	approved map[string]bool
}

func newFakeGrants() *fakeGrants {
	return &fakeGrants{grants: map[string]*db.InterceptGrant{}, approved: map[string]bool{}}
}

func gkey(rule int64, subject string) string {
	return strings.Join([]string{string(rune(rule)), subject}, "|")
}

func (f *fakeGrants) UpsertInterceptGrant(rule int64, subject, by string, ttl time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grants[gkey(rule, subject)] = &db.InterceptGrant{RuleID: rule, Subject: subject, GrantedBy: by, GrantedAt: time.Now(), ExpiresAt: time.Now().Add(ttl)}
	return nil
}

func (f *fakeGrants) ActiveInterceptGrant(rule int64, subject string) (*db.InterceptGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.grants[gkey(rule, subject)]
	if g == nil || time.Now().After(g.ExpiresAt) {
		return nil, nil
	}
	return g, nil
}

func (f *fakeGrants) HostApprovedAnyPort(host string) (bool, error) { return f.approved[host], nil }

func TestGrantSubjects(t *testing.T) {
	cases := map[string][]string{
		`{"action":"run","module":"auxiliary/scanner/ssh/ssh_login","options":{"RHOSTS":"a.example, 203.0.113.5"}}`: {"host:a.example", "host:203.0.113.5"},
		`{"action":"session_cmd","session_id":3,"command":"id"}`:                                                    {"session:3"},
		`{"action":"run","module":"post/linux/gather/enum_system","options":{"SESSION":"2"}}`:                       {"session:2"},
		`{"action":"run","module":"evasion/windows/x"}`:                                                             {"module:evasion/windows/x"},
	}
	for in, want := range cases {
		if got := grantSubjects("metasploit", []byte(in)); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
	if got := grantSubjects("Bash", []byte(`{"command":"ls"}`)); got != nil {
		t.Errorf("Bash: %v, want none", got)
	}
}

// An approval is remembered per rule and per target: the same kind of action on
// the same approved target runs, another target, another rule, an expired
// grant or a target that is no longer approved asks again.
func TestGrantCovers(t *testing.T) {
	g := newGate(t)
	fg := newFakeGrants()
	fg.approved["a.example"], fg.approved["b.example"] = true, true
	g.ic.SetGrantStore(fg)
	login := Decision{Action: "ask", RuleID: 7, RuleName: "logins"}
	call := []byte(`{"action":"run","module":"auxiliary/scanner/ssh/ssh_login","options":{"RHOSTS":"a.example"}}`)

	if ok, _ := g.ic.GrantCovers(login, "metasploit", call); ok {
		t.Fatal("covered before any approval")
	}
	g.ic.RecordGrants(login, "metasploit", call, "operator")
	if ok, why := g.ic.GrantCovers(login, "metasploit", call); !ok || !strings.Contains(why, "host:a.example") {
		t.Errorf("same rule, same target: covered=%v %q", ok, why)
	}
	smb := []byte(`{"action":"run","module":"auxiliary/scanner/smb/smb_login","options":{"RHOSTS":"a.example"}}`)
	if ok, _ := g.ic.GrantCovers(login, "metasploit", smb); !ok {
		t.Error("another module of the same rule on the same target asks again")
	}
	both := []byte(`{"action":"run","module":"auxiliary/scanner/ssh/ssh_login","options":{"RHOSTS":"a.example b.example"}}`)
	if ok, _ := g.ic.GrantCovers(login, "metasploit", both); ok {
		t.Error("a call with an ungranted target is covered")
	}
	if ok, _ := g.ic.GrantCovers(Decision{Action: "ask", RuleID: 8}, "metasploit", call); ok {
		t.Error("another rule is covered")
	}
	fg.approved["a.example"] = false
	if ok, _ := g.ic.GrantCovers(login, "metasploit", call); ok {
		t.Error("a target no longer approved is still covered")
	}
	fg.approved["a.example"] = true
	fg.grants[gkey(7, "host:a.example")].ExpiresAt = time.Now().Add(-time.Minute)
	if ok, _ := g.ic.GrantCovers(login, "metasploit", call); ok {
		t.Error("an expired grant covers")
	}
	// Only ask decisions of the remembered tools.
	if ok, _ := g.ic.GrantCovers(Decision{Action: "deny", RuleID: 7}, "metasploit", call); ok {
		t.Error("a deny is covered")
	}
	if ok, _ := g.ic.GrantCovers(login, "Bash", []byte(`{"command":"ssh a.example"}`)); ok {
		t.Error("Bash is covered")
	}
	if ttl := db.MetasploitGrantTTL; ttl != 7*24*time.Hour {
		t.Errorf("grant TTL %v, want 7 days", ttl)
	}
}

// The metasploit tool is always checked against the rules, whatever the saved
// enabled-tools list says.
func TestMetasploitAlwaysRuled(t *testing.T) {
	ic := New(nil)
	ic.mu.Lock()
	ic.enabledTools = map[string]bool{"Bash": true}
	ic.mu.Unlock()
	if !ic.IsToolEnabled("metasploit") {
		t.Error("metasploit is not checked against the rules")
	}
	if ic.IsToolEnabled("WebFetch") {
		t.Error("the saved list no longer applies to other tools")
	}
}
