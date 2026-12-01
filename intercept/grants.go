package intercept

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Remembered approvals of ask rules. A human approval of a Metasploit ask rule
// is stored per subject of the call (each target host in RHOSTS, the session of
// a session command or a post module, or the module when there is neither); a
// later call that the same rule asks about runs without a prompt while every
// one of its subjects holds an unexpired grant (db.MetasploitGrantTTL). A host
// grant also ends early when the host is no longer approved (no active pin on
// any port and not a recorded asset).

// grantStore is where grants live. The database implements it.
type grantStore interface {
	UpsertInterceptGrant(ruleID int64, subject, grantedBy string, ttl time.Duration) error
	ActiveInterceptGrant(ruleID int64, subject string) (*db.InterceptGrant, error)
	HostApprovedAnyPort(host string) (bool, error)
}

// grantTools are the tools whose ask approvals are remembered.
var grantTools = map[string]bool{"metasploit": true}

// SetGrantStore replaces the grant store (tests).
func (i *Interceptor) SetGrantStore(s grantStore) {
	i.mu.Lock()
	i.grants = s
	i.mu.Unlock()
}

func (i *Interceptor) grantStore() grantStore {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.grants
}

// grantSubjects are the subjects an approval of the call covers: "host:<h>" per
// RHOSTS entry, "session:<id>" for a session command or a SESSION option, else
// "module:<path>".
func grantSubjects(toolName string, input []byte) []string {
	if !grantTools[toolName] {
		return nil
	}
	var in struct {
		Action    string            `json:"action"`
		Module    string            `json:"module"`
		Options   map[string]string `json:"options"`
		SessionID int               `json:"session_id"`
	}
	if json.Unmarshal(input, &in) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if in.Action == "session_cmd" {
		if in.SessionID > 0 {
			add(fmt.Sprintf("session:%d", in.SessionID))
		}
		return out
	}
	for k, v := range in.Options {
		if strings.EqualFold(k, "SESSION") && strings.TrimSpace(v) != "" {
			add("session:" + strings.TrimSpace(v))
		}
	}
	for _, t := range metasploitTargets(input) {
		add("host:" + t.Host)
	}
	if len(out) == 0 && strings.TrimSpace(in.Module) != "" {
		add("module:" + strings.TrimSpace(in.Module))
	}
	return out
}

// GrantCovers reports whether the ask decision dec on this call is covered by
// remembered approvals, and describes them for the audit row.
func (i *Interceptor) GrantCovers(dec Decision, toolName string, input []byte) (bool, string) {
	gs := i.grantStore()
	if gs == nil || dec.Action != "ask" || dec.RuleID == 0 {
		return false, ""
	}
	subjects := grantSubjects(toolName, input)
	if len(subjects) == 0 {
		return false, ""
	}
	var parts []string
	for _, s := range subjects {
		g, err := gs.ActiveInterceptGrant(dec.RuleID, s)
		if err != nil || g == nil {
			return false, ""
		}
		if host, ok := strings.CutPrefix(s, "host:"); ok && !i.hostStillApproved(gs, host) {
			return false, ""
		}
		parts = append(parts, fmt.Sprintf("%s (granted %s by %s, until %s)", s,
			g.GrantedAt.UTC().Format(time.RFC3339), g.GrantedBy, g.ExpiresAt.UTC().Format(time.RFC3339)))
	}
	return true, fmt.Sprintf("allowed by grant: rule %q, %s", dec.RuleName, strings.Join(parts, "; "))
}

// hostStillApproved: a host grant holds only while the host is approved (an
// active pin on any port), a recorded asset, or on the egress allowlist.
func (i *Interceptor) hostStillApproved(gs grantStore, host string) bool {
	if ok, err := gs.HostApprovedAnyPort(host); err == nil && ok {
		return true
	}
	if i.isAsset(host) {
		return true
	}
	return i.inEgressAllowlist(host)
}

// RecordGrants remembers a human approval of the ask decision dec for every
// subject of the call. Best effort: a failed write only means the next call
// asks again.
func (i *Interceptor) RecordGrants(dec Decision, toolName string, input []byte, grantedBy string) {
	gs := i.grantStore()
	if gs == nil || dec.Action != "ask" || dec.RuleID == 0 {
		return
	}
	if grantedBy == "" {
		grantedBy = "operator"
	}
	for _, s := range grantSubjects(toolName, input) {
		if err := gs.UpsertInterceptGrant(dec.RuleID, s, grantedBy, db.MetasploitGrantTTL); err != nil {
			log.Printf("[intercept] remember approval of rule %d for %s: %v", dec.RuleID, s, err)
		}
	}
}
