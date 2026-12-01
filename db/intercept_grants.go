package db

import (
	"database/sql"
	"errors"
	"time"
)

// InterceptGrant is a remembered approval of an ask rule for one subject.
type InterceptGrant struct {
	RuleID    int64
	Subject   string
	GrantedBy string
	GrantedAt time.Time
	ExpiresAt time.Time
}

// UpsertInterceptGrant records that a human approved ruleID for subject; a
// grant that already exists is renewed for ttl from now.
func (d *DB) UpsertInterceptGrant(ruleID int64, subject, grantedBy string, ttl time.Duration) error {
	_, err := d.Exec(`INSERT INTO intercept_grants(rule_id, subject, granted_by, granted_at, expires_at)
VALUES ($1, $2, $3, now(), now() + make_interval(secs => $4))
ON CONFLICT (rule_id, subject) DO UPDATE SET granted_by=EXCLUDED.granted_by, granted_at=now(), expires_at=EXCLUDED.expires_at`,
		ruleID, subject, grantedBy, ttl.Seconds())
	return err
}

// ActiveInterceptGrant returns the unexpired grant of ruleID for subject, or
// nil.
func (d *DB) ActiveInterceptGrant(ruleID int64, subject string) (*InterceptGrant, error) {
	g := InterceptGrant{RuleID: ruleID, Subject: subject}
	err := d.QueryRow(`SELECT granted_by, granted_at, expires_at FROM intercept_grants
WHERE rule_id=$1 AND subject=$2 AND expires_at > now()`, ruleID, subject).Scan(&g.GrantedBy, &g.GrantedAt, &g.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// HostApprovedAnyPort reports whether host has an active pin on any port in
// any scope: a remembered approval of a host ends when its pins are revoked.
func (d *DB) HostApprovedAnyPort(host string) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM target_pins WHERE host=$1 AND status='active')`, host).Scan(&ok)
	return ok, err
}
