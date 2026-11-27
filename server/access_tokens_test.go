package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Every allowlisted pattern must be registered exactly as written, or the
// route silently refuses tokens (mux.Handler reports the registered pattern).
func TestAccessTokenRoutesAreRegistered(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`HandleFunc\("([A-Z]+ /api/[^"]*)"`)
	registered := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllSubmatch(b, -1) {
			registered[string(m[1])] = true
		}
	}
	for p := range accessTokenRoutes {
		if !strings.HasPrefix(p, "GET ") {
			t.Errorf("%s: access tokens are read-only, only GET routes may be listed", p)
		}
		if !registered[p] {
			t.Errorf("%s is allowlisted but not registered", p)
		}
	}
}

func TestNewAccessTokenShape(t *testing.T) {
	tok, prefix, err := newAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, accessTokenPrefix) || len(tok) != len(accessTokenPrefix)+43 {
		t.Fatalf("token %q", tok)
	}
	if !strings.HasPrefix(tok, prefix) || len(prefix) != len(accessTokenPrefix)+accessTokenShownChars {
		t.Fatalf("prefix %q", prefix)
	}
	other, _, _ := newAccessToken()
	if other == tok {
		t.Fatal("two tokens are equal")
	}
	if hashAccessToken(tok) == hashAccessToken(other) || len(hashAccessToken(tok)) != 64 {
		t.Fatal("bad hash")
	}
}

// An access token is never a session, and without a database it opens nothing.
func TestAccessTokenFailsClosedWithoutPG(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, _, _ := newAccessToken()
	if s.sessionOK(tok) {
		t.Fatal("sessionOK accepted an access token")
	}
	reached := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tasks", func(w http.ResponseWriter, r *http.Request) { reached = true })
	h := s.requireAuth(mux)
	for _, tc := range []struct {
		name string
		req  func() *http.Request
		want int
	}{
		{"bearer, no PG", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.Header.Set("Authorization", "Bearer "+tok)
			return r
		}, 503},
		{"query param", func() *http.Request { return httptest.NewRequest("GET", "/api/tasks?token="+tok, nil) }, 401},
		{"cookie", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
			return r
		}, 401},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, tc.req())
		if w.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.want)
		}
	}
	if reached {
		t.Fatal("handler reached")
	}

	// A handler that is not the routing mux refuses every access token.
	s2 := &Server{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	s2.requireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(w, r)
	if w.Code != 403 || reached {
		t.Fatalf("non-mux handler: status %d reached %v", w.Code, reached)
	}
}

func TestAccessTokenThroughRealMux(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	stamp := time.Now().UnixNano()
	s.authHashKey = fmt.Sprintf("test.password_hash.%d", stamp)
	s.authVersionKey = fmt.Sprintf("test.password_version.%d", stamp)
	name := fmt.Sprintf("at-test-%d", stamp)
	defer func() { // deferred, not t.Cleanup: it must run before m.Close
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
		_, _ = m.pg.Exec(`DELETE FROM api_tokens WHERE name=$1`, name)
	}()
	h := s.Handler()
	session, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, bearer string, body any) *httptest.ResponseRecorder {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, path, rd)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do("POST", "/api/access-tokens", session, map[string]any{"name": name, "expires_days": 7}); w.Code != 400 {
		t.Fatalf("bad expiry accepted: %d", w.Code)
	}
	w := do("POST", "/api/access-tokens", session, map[string]any{"name": name, "expires_days": 30})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created struct {
		Token string      `json:"token"`
		Item  db.APIToken `json:"item"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, created.Item.Prefix) || created.Item.ExpiresAt == nil {
		t.Fatalf("created = %+v", created)
	}
	tok := created.Token

	// The list never carries the token or its hash.
	w = do("GET", "/api/access-tokens", session, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), tok) || strings.Contains(w.Body.String(), hashAccessToken(tok)) {
		t.Fatalf("list leaks the token: %d", w.Code)
	}

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/tasks", 200},
		{"GET", "/api/exploration/findings/stats", 200},
		{"GET", "/api/exploration/findings/export", 403},
		{"GET", "/api/tasks/1/credentials", 403},
		{"GET", "/api/settings", 403},
		{"GET", "/api/access-tokens", 403},
		{"POST", "/api/tasks", 403},
		{"DELETE", fmt.Sprintf("/api/access-tokens/%d", created.Item.ID), 403},
		{"GET", "/api/workspace/read", 403},
	} {
		if w := do(tc.method, tc.path, tok, nil); w.Code != tc.want {
			t.Errorf("%s %s: status %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	if w := do("GET", "/api/tasks", accessTokenPrefix+"not-a-real-token", nil); w.Code != 401 {
		t.Errorf("unknown token: %d", w.Code)
	}

	if w := do("DELETE", fmt.Sprintf("/api/access-tokens/%d", created.Item.ID), session, nil); w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/tasks", tok, nil); w.Code != 401 {
		t.Fatalf("revoked token still works: %d", w.Code)
	}
}
