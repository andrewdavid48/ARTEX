package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// APIToken is one read-only access token (migration 10002). The token itself
// is never stored; TokenHash is the hex SHA-256 the server looks it up by.
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// ErrAPITokenNotFound is returned when no token row matches.
var ErrAPITokenNotFound = errors.New("access token not found")

// apiTokenTouchInterval is how stale last_used_at may get before a request
// writes it again, so that a busy client does not write the row on every call.
const apiTokenTouchInterval = time.Minute

const apiTokenCols = `id, name, prefix, scope, created_at, last_used_at, expires_at, revoked_at`

func scanAPIToken(sc interface{ Scan(...any) error }) (*APIToken, error) {
	var t APIToken
	var last, exp, rev sql.NullTime
	if err := sc.Scan(&t.ID, &t.Name, &t.Prefix, &t.Scope, &t.CreatedAt, &last, &exp, &rev); err != nil {
		return nil, err
	}
	t.LastUsedAt, t.ExpiresAt, t.RevokedAt = nullTimePtr(last), nullTimePtr(exp), nullTimePtr(rev)
	return &t, nil
}

func nullTimePtr(n sql.NullTime) *time.Time {
	if !n.Valid {
		return nil
	}
	t := n.Time
	return &t
}

// CreateAPIToken stores a new read token. expiresAt nil means it never expires.
func (d *DB) CreateAPIToken(ctx context.Context, name, prefix, tokenHash string, expiresAt *time.Time) (*APIToken, error) {
	row := d.QueryRowContext(ctx, `INSERT INTO api_tokens(name, prefix, token_hash, expires_at)
VALUES($1, $2, $3, $4) RETURNING `+apiTokenCols, name, prefix, tokenHash, expiresAt)
	return scanAPIToken(row)
}

// ListAPITokens returns every token, newest first, revoked ones included.
func (d *DB) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// CountActiveAPITokens counts tokens that are neither revoked nor expired.
func (d *DB) CountActiveAPITokens(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens
WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())`).Scan(&n)
	return n, err
}

// RevokeAPIToken marks a token revoked. Revoking an already revoked token
// keeps its first revocation time and is not an error.
func (d *DB) RevokeAPIToken(ctx context.Context, id int64) (*APIToken, error) {
	row := d.QueryRowContext(ctx, `UPDATE api_tokens SET revoked_at=COALESCE(revoked_at, NOW())
WHERE id=$1 RETURNING `+apiTokenCols, id)
	t, err := scanAPIToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPITokenNotFound
	}
	return t, err
}

// UseAPIToken looks up a live token by hash and records the use. It returns
// ErrAPITokenNotFound when no token matches or the match is revoked or expired.
func (d *DB) UseAPIToken(ctx context.Context, tokenHash string) (*APIToken, error) {
	row := d.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens
WHERE token_hash=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())`, tokenHash)
	t, err := scanAPIToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPITokenNotFound
	}
	if err != nil {
		return nil, err
	}
	if t.LastUsedAt == nil || time.Since(*t.LastUsedAt) > apiTokenTouchInterval {
		// Best effort: a failed write must not refuse an otherwise valid request.
		_, _ = d.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=NOW() WHERE id=$1`, t.ID)
	}
	return t, nil
}
