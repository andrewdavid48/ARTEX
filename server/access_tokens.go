package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Read-only access tokens (migration 10002) let an API client such as
// cmd/artex-mcp read tasks, findings, reports and runs without holding a
// console session. A token is accepted only as Authorization: Bearer, only on
// the GET routes in accessTokenRoutes, and never by sessionOK: every other
// route, and every handler that checks the session itself, refuses it.

const (
	accessTokenPrefix     = "artex_ro_"
	accessTokenRandBytes  = 32
	accessTokenShownChars = 8 // random characters kept in the stored prefix
	maxAccessTokenName    = 64
	maxActiveAccessTokens = 50
)

// accessTokenRoutes are the mux patterns an access token may reach: the reads
// behind the artex-mcp tools. A pattern is matched against the one the real
// mux picks for the request, so a request for a neighbouring route such as
// /api/exploration/findings/export is refused even though it looks like
// /api/exploration/findings/{id}.
var accessTokenRoutes = map[string]bool{
	"GET /api/stats":                             true,
	"GET /api/tasks":                             true,
	"GET /api/tasks/{id}":                        true,
	"GET /api/tasks/{id}/outcome":                true,
	"GET /api/tasks/{id}/coverage":               true,
	"GET /api/exploration/findings":              true,
	"GET /api/exploration/findings/stats":        true,
	"GET /api/exploration/findings/{id}":         true,
	"GET /api/exploration/findings/{id}/lineage": true,
	"GET /api/exploration/findings/{id}/retests": true,
	"GET /api/report":                            true,
	"GET /api/exploration/intents":               true,
	"GET /api/exploration/main-sessions":         true,
	"GET /api/exploration/activity":              true,
}

// bearerAccessToken returns the access token in the Authorization header, or "".
// Cookies and the ?token= query never carry one: a query string ends up in logs.
func bearerAccessToken(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, accessTokenPrefix) {
		return ""
	}
	return tok
}

func hashAccessToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// newAccessToken returns a fresh token and the prefix stored to identify it.
func newAccessToken() (token, prefix string, err error) {
	buf := make([]byte, accessTokenRandBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token = accessTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return token, token[:len(accessTokenPrefix)+accessTokenShownChars], nil
}

// serveAccessToken authorizes a request that carries an access token and, when
// allowed, serves it. mux must be the mux h routes with; any other handler
// refuses every access token, so a wiring change fails closed.
func (s *Server) serveAccessToken(w http.ResponseWriter, r *http.Request, h http.Handler, tok string) {
	mux, ok := h.(*http.ServeMux)
	if !ok {
		writeErr(w, 403, "access tokens are not accepted here")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "management console data source (PostgreSQL) is not connected")
		return
	}
	if _, err := s.m.pg.UseAPIToken(r.Context(), hashAccessToken(tok)); err != nil {
		if errors.Is(err, db.ErrAPITokenNotFound) {
			writeErr(w, 401, "access token is invalid, expired or revoked")
			return
		}
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if _, pattern := mux.Handler(r); !accessTokenRoutes[pattern] {
		writeErr(w, 403, "this access token is read-only and cannot reach this route")
		return
	}
	h.ServeHTTP(w, r)
}

// GET /api/access-tokens
func (s *Server) accessTokenList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

type accessTokenCreateRequest struct {
	Name        string `json:"name"`
	ExpiresDays int    `json:"expires_days"` // 0 = never
}

var accessTokenExpiries = map[int]bool{0: true, 30: true, 90: true}

// POST /api/access-tokens — the response carries the token; it is never shown again.
func (s *Server) accessTokenCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req accessTokenCreateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "request body is not valid JSON: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > maxAccessTokenName {
		writeErr(w, 400, "name must be 1 to 64 characters")
		return
	}
	if !accessTokenExpiries[req.ExpiresDays] {
		writeErr(w, 400, "expires_days must be 30, 90 or 0 (never)")
		return
	}
	active, err := pg.CountActiveAPITokens(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if active >= maxActiveAccessTokens {
		writeErr(w, 409, "too many active access tokens; revoke one first")
		return
	}
	tok, prefix, err := newAccessToken()
	if err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	var exp *time.Time
	if req.ExpiresDays > 0 {
		t := time.Now().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		exp = &t
	}
	row, err := pg.CreateAPIToken(r.Context(), name, prefix, hashAccessToken(tok), exp)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[auth] access token %d created: name=%q prefix=%s expires_days=%d from %s", row.ID, row.Name, row.Prefix, req.ExpiresDays, clientIP(r, s.trustedProxies))
	writeJSON(w, 201, map[string]any{"token": tok, "item": row})
}

// DELETE /api/access-tokens/{id} — revokes; the row stays as a record.
func (s *Server) accessTokenRevoke(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid id")
		return
	}
	row, err := pg.RevokeAPIToken(r.Context(), id)
	if errors.Is(err, db.ErrAPITokenNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[auth] access token %d revoked: name=%q prefix=%s from %s", row.ID, row.Name, row.Prefix, clientIP(r, s.trustedProxies))
	writeJSON(w, 200, row)
}
