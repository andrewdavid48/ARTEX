package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAPITokenLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const live, expired = "t-hash-live", "t-hash-expired"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM api_tokens WHERE token_hash IN ($1, $2)`, live, expired) })

	tok, err := d.CreateAPIToken(ctx, "laptop", "artex_ro_abcd1234", live, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if tok.Scope != "read" || tok.ExpiresAt != nil || tok.RevokedAt != nil || tok.LastUsedAt != nil {
		t.Fatalf("created = %+v", tok)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := d.CreateAPIToken(ctx, "old", "artex_ro_zzzz0000", expired, &past); err != nil {
		t.Fatal(err)
	}

	used, err := d.UseAPIToken(ctx, live)
	if err != nil || used.ID != tok.ID {
		t.Fatalf("UseAPIToken live = %+v, %v", used, err)
	}
	var last *time.Time
	if err := d.QueryRow(`SELECT last_used_at FROM api_tokens WHERE id=$1`, tok.ID).Scan(&last); err != nil || last == nil {
		t.Fatalf("last_used_at not recorded: %v %v", last, err)
	}
	if _, err := d.UseAPIToken(ctx, expired); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("expired token accepted: %v", err)
	}
	if _, err := d.UseAPIToken(ctx, "no-such-hash"); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("unknown token: %v", err)
	}

	rev, err := d.RevokeAPIToken(ctx, tok.ID)
	if err != nil || rev.RevokedAt == nil {
		t.Fatalf("RevokeAPIToken = %+v, %v", rev, err)
	}
	again, err := d.RevokeAPIToken(ctx, tok.ID)
	if err != nil || !again.RevokedAt.Equal(*rev.RevokedAt) {
		t.Fatalf("second revoke changed time: %+v, %v", again, err)
	}
	if _, err := d.UseAPIToken(ctx, live); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("revoked token accepted: %v", err)
	}
	if _, err := d.RevokeAPIToken(ctx, -1); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("revoke missing: %v", err)
	}

	list, err := d.ListAPITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, x := range list {
		if x.Name == "laptop" || x.Name == "old" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("list missing rows: %+v", list)
	}
}
