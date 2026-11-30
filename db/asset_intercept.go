package db

import (
	"database/sql"
	"errors"
	"time"
)

// ErrBuiltinAssetRule refuses a change to a built-in asset rule. Built-in rules
// mirror the hardcoded protected-domain list (package protected), which is
// enforced whatever the rows say; the rows are display-only and locked.
var ErrBuiltinAssetRule = errors.New("built-in asset rules are hardcoded and cannot be edited, disabled or deleted")

// AssetInterceptRule is one row of asset_intercept_rules — a global asset
// blocklist entry. Unlike intercept_rules (which matches tool name / input),
// these match the *target asset*: an exact/fuzzy domain·ip·url, or a CIDR range.
// This layer only stores rules; the matching/enforcement logic lives elsewhere.
type AssetInterceptRule struct {
	ID      int64  `json:"id"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"` // exact_domain|exact_ip|exact_url|fuzzy_domain|fuzzy_ip|fuzzy_url|cidr
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
	Builtin bool   `json:"builtin"`
	// Action is only used by task-level rules: 'block'=intercept, 'allow'=allow (whitelist).
	// Global rules (asset_intercept_rules) do not have this column; it is always empty and treated as intercept.
	Action    string    `json:"action,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const assetInterceptRuleCols = `id, enabled, kind, pattern, note, builtin, created_at, updated_at`

func scanAssetInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note, &r.Builtin, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListAssetInterceptRules returns all rules, built-ins first then newest first.
func (d *DB) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	rows, err := d.Query(`SELECT ` + assetInterceptRuleCols + ` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		r, err := scanAssetInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateAssetInterceptRule inserts a new user rule (builtin is always false here).
func (d *DB) CreateAssetInterceptRule(kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	row := d.QueryRow(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES ($1, $2, $3, $4, false)
RETURNING `+assetInterceptRuleCols,
		enabled, kind, pattern, note)
	return scanAssetInterceptRule(row)
}

// UpdateAssetInterceptRule replaces the editable fields of an existing user
// rule. A built-in rule is refused with ErrBuiltinAssetRule.
func (d *DB) UpdateAssetInterceptRule(id int64, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	row := d.QueryRow(`
UPDATE asset_intercept_rules
   SET enabled=$2, kind=$3, pattern=$4, note=$5
WHERE id=$1 AND builtin=false
RETURNING `+assetInterceptRuleCols,
		id, enabled, kind, pattern, note)
	r, err := scanAssetInterceptRule(row)
	if errors.Is(err, sql.ErrNoRows) && d.isBuiltinAssetRule(id) {
		return r, ErrBuiltinAssetRule
	}
	return r, err
}

// DeleteAssetInterceptRule removes a user rule. A built-in rule is refused with
// ErrBuiltinAssetRule.
func (d *DB) DeleteAssetInterceptRule(id int64) error {
	if d.isBuiltinAssetRule(id) {
		return ErrBuiltinAssetRule
	}
	_, err := d.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1 AND builtin=false`, id)
	return err
}

// ToggleAssetInterceptRule flips the enabled state of a user rule. A built-in
// rule is refused with ErrBuiltinAssetRule.
func (d *DB) ToggleAssetInterceptRule(id int64, enabled bool) error {
	if d.isBuiltinAssetRule(id) {
		return ErrBuiltinAssetRule
	}
	_, err := d.Exec(`UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1 AND builtin=false`, id, enabled)
	return err
}

// isBuiltinAssetRule reports whether id is a built-in rule. A failed read is
// treated as built-in, so the refusal fails closed.
func (d *DB) isBuiltinAssetRule(id int64) bool {
	var builtin bool
	err := d.QueryRow(`SELECT builtin FROM asset_intercept_rules WHERE id=$1`, id).Scan(&builtin)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	return err != nil || builtin
}
