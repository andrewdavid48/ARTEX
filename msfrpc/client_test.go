package msfrpc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vmihailenco/msgpack/v5"
)

func TestCallLogsInAndDecodes(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req []any
		if err := msgpack.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		method := req[0].(string)
		calls = append(calls, method)
		var out map[string]any
		switch method {
		case "auth.login":
			if req[2] != "secret" {
				out = map[string]any{"error": true, "error_class": "Msf::RPC::Exception", "error_message": "Login Failed"}
			} else {
				out = map[string]any{"result": "success", "token": "T1"}
			}
		default:
			if req[1] != "T1" {
				out = map[string]any{"error": true, "error_message": "Invalid Authentication Token"}
			} else {
				out = map[string]any{"version": []byte("6.5.9"), "nested": map[any]any{"k": []byte("v")}}
			}
		}
		b, _ := msgpack.Marshal(out)
		w.Write(b)
	}))
	defer srv.Close()
	c := New(strings.TrimPrefix(srv.URL, "http://"), "msf", "secret")
	res, err := c.Call(context.Background(), "core.version")
	if err != nil {
		t.Fatal(err)
	}
	if res["version"] != "6.5.9" || res["nested"].(map[string]any)["k"] != "v" {
		t.Errorf("res = %#v", res)
	}
	if strings.Join(calls, ",") != "auth.login,core.version" {
		t.Errorf("calls = %v", calls)
	}
	bad := New(strings.TrimPrefix(srv.URL, "http://"), "msf", "wrong")
	if _, err := bad.Call(context.Background(), "core.version"); err == nil {
		t.Error("wrong password accepted")
	}
}
