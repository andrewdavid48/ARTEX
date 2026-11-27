package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAPI records requests and answers every GET with {"path": ..., "query": ...}.
type fakeAPI struct {
	mu        sync.Mutex
	reqs      []*http.Request
	validTok  string
	password  string
	logins    int
	failPaths map[string]int
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r)
	if r.URL.Path == "/api/auth/login" {
		f.logins++
		var body struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || body.Username != "ARTEX" || body.Password != f.password {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"Incorrect username or password"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": f.validTok})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.validTok {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	if code := f.failPaths[r.URL.Path]; code != 0 {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"path": r.URL.EscapedPath(), "query": r.URL.RawQuery})
}

func (f *fakeAPI) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.reqs {
		out = append(out, r.Method+" "+r.URL.Path)
	}
	return out
}

func rpc(t *testing.T, c *client, method string, params any) map[string]any {
	t.Helper()
	p, _ := json.Marshal(params)
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": json.RawMessage(p)})
	var out bytes.Buffer
	if err := serve(context.Background(), bytes.NewReader(append(line, '\n')), &out, c); err != nil {
		t.Fatal(err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("bad response %q: %v", out.String(), err)
	}
	return resp
}

func callText(t *testing.T, c *client, name string, a map[string]any) (string, bool) {
	t.Helper()
	resp := rpc(t, c, "tools/call", map[string]any{"name": name, "arguments": a})
	if resp["error"] != nil {
		t.Fatalf("rpc error: %v", resp["error"])
	}
	res := resp["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func newFake(t *testing.T) (*fakeAPI, *httptest.Server) {
	f := &fakeAPI{validTok: "good", password: "pw-123456789012", failPaths: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func TestInitializeAndList(t *testing.T) {
	_, srv := newFake(t)
	c := newClient(srv.URL, "good", "")

	init := rpc(t, c, "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	if v := init["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Fatalf("protocolVersion = %v", v)
	}
	init = rpc(t, c, "initialize", map[string]any{"protocolVersion": "1999-01-01"})
	if v := init["result"].(map[string]any)["protocolVersion"]; v != latestProtocol {
		t.Fatalf("fallback protocolVersion = %v", v)
	}

	list := rpc(t, c, "tools/list", nil)
	got := list["result"].(map[string]any)["tools"].([]any)
	if len(got) != 10 {
		t.Fatalf("tools = %d, want 10", len(got))
	}
	for _, x := range got {
		m := x.(map[string]any)
		if m["annotations"].(map[string]any)["readOnlyHint"] != true {
			t.Errorf("%v not marked read-only", m["name"])
		}
		if m["inputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("%v schema not an object", m["name"])
		}
	}
}

func TestNotificationGetsNoReply(t *testing.T) {
	_, srv := newFake(t)
	var out bytes.Buffer
	in := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	if err := serve(context.Background(), strings.NewReader(in), &out, newClient(srv.URL, "good", "")); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("notification answered: %q", out.String())
	}
}

func TestUnknownMethodAndTool(t *testing.T) {
	_, srv := newFake(t)
	c := newClient(srv.URL, "good", "")
	if e := rpc(t, c, "resources/list", nil)["error"].(map[string]any); e["code"].(float64) != -32601 {
		t.Fatalf("code = %v", e["code"])
	}
	if e := rpc(t, c, "tools/call", map[string]any{"name": "nope"})["error"]; e == nil {
		t.Fatal("unknown tool accepted")
	}
}

func TestGetFindingCombinesAndEscapes(t *testing.T) {
	f, srv := newFake(t)
	c := newClient(srv.URL, "good", "")
	text, isErr := callText(t, c, "artex_get_finding", map[string]any{"id": "../tasks/1", "context_task": "7"})
	if isErr {
		t.Fatal(text)
	}
	if !strings.HasPrefix(text, untrustedNotice) {
		t.Fatal("missing untrusted-data notice")
	}
	var got map[string]map[string]string
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, untrustedNotice)), &got); err != nil {
		t.Fatal(err)
	}
	if p := got["finding"]["path"]; p != "/api/exploration/findings/..%2Ftasks%2F1" {
		t.Fatalf("finding path = %q", p)
	}
	if q := got["finding"]["query"]; q != "context_task=7" {
		t.Fatalf("finding query = %q", q)
	}
	if got["lineage"] == nil || got["retests"] == nil {
		t.Fatalf("missing parts: %v", got)
	}
	for _, m := range f.methods() {
		if !strings.HasPrefix(m, "GET ") {
			t.Fatalf("non-GET request: %s", m)
		}
	}
}

func TestOptionalPartFailureInline(t *testing.T) {
	f, srv := newFake(t)
	f.failPaths["/api/tasks/5/outcome"] = 500
	text, isErr := callText(t, newClient(srv.URL, "good", ""), "artex_get_task", map[string]any{"id": 5})
	if isErr {
		t.Fatal(text)
	}
	if !strings.Contains(text, `"outcome":{"error":"ARTEX API returned 500: boom"}`) {
		t.Fatalf("outcome error not inline: %s", text)
	}

	f.failPaths["/api/tasks/5"] = 404
	text, isErr = callText(t, newClient(srv.URL, "good", ""), "artex_get_task", map[string]any{"id": 5})
	if !isErr || !strings.Contains(text, "404") {
		t.Fatalf("required part failure not an error: %v %s", isErr, text)
	}
}

func TestListFindingsDefaultsAndTaskMode(t *testing.T) {
	_, srv := newFake(t)
	c := newClient(srv.URL, "good", "")
	text, _ := callText(t, c, "artex_list_findings", map[string]any{"severity": "high"})
	var got map[string]string
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, untrustedNotice)), &got); err != nil {
		t.Fatal(err)
	}
	if got["query"] != "limit=50&page=1&severity=high" {
		t.Fatalf("global query wrong: %s", got["query"])
	}
	text, _ = callText(t, c, "artex_list_findings", map[string]any{"task": "3", "severity": "high"})
	if !strings.Contains(text, `"query":"task=3"`) {
		t.Fatalf("task query wrong: %s", text)
	}
}

func TestRequiredArgs(t *testing.T) {
	_, srv := newFake(t)
	c := newClient(srv.URL, "good", "")
	for _, name := range []string{"artex_get_task", "artex_task_coverage", "artex_get_finding", "artex_get_report", "artex_list_runs", "artex_run_activity"} {
		if _, isErr := callText(t, c, name, map[string]any{}); !isErr {
			t.Errorf("%s accepted missing required arg", name)
		}
	}
}

func TestPasswordLoginAndRetry(t *testing.T) {
	f, srv := newFake(t)
	// Stale token: first call gets 401, client logs in and retries.
	c := newClient(srv.URL, "stale", f.password)
	if text, isErr := callText(t, c, "artex_stats", nil); isErr {
		t.Fatal(text)
	}
	if f.logins != 1 {
		t.Fatalf("logins = %d", f.logins)
	}
	// Cached token reused.
	if _, isErr := callText(t, c, "artex_list_tasks", nil); isErr || f.logins != 1 {
		t.Fatalf("token not reused: logins=%d", f.logins)
	}
	// No token at all: logs in up front.
	c2 := newClient(srv.URL, "", f.password)
	if _, isErr := callText(t, c2, "artex_stats", nil); isErr || f.logins != 2 {
		t.Fatalf("up-front login failed: logins=%d", f.logins)
	}
	// Wrong password surfaces as a tool error.
	c3 := newClient(srv.URL, "", "wrong")
	if text, isErr := callText(t, c3, "artex_stats", nil); !isErr || !strings.Contains(text, "login") {
		t.Fatalf("bad password: %v %s", isErr, text)
	}
}

func TestOversizeResponseRejected(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`"` + strings.Repeat("a", maxBodyBytes+10) + `"`))
	}))
	defer big.Close()
	text, isErr := callText(t, newClient(big.URL, "x", ""), "artex_stats", nil)
	if !isErr || !strings.Contains(text, "exceeds") {
		t.Fatalf("oversize not rejected: %v %.80s", isErr, text)
	}
}
