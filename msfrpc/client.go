// Package msfrpc is a minimal client of the Metasploit RPC service (msfrpcd,
// MessagePack over HTTP). Only the ARTEX server holds its credentials: agent
// processes reach Metasploit through the server's metasploit tool, never
// directly.
package msfrpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vmihailenco/msgpack/v5"
)

// Client calls one msfrpcd. Safe for concurrent use; it logs in on first use
// and again when the token is rejected.
type Client struct {
	url, user, pass string
	http            *http.Client

	mu    sync.Mutex
	token string
}

// New returns a client of the msfrpcd listening on addr (host:port, plain HTTP).
func New(addr, user, pass string) *Client {
	return &Client{url: "http://" + addr + "/api/", user: user, pass: pass,
		http: &http.Client{Timeout: 60 * time.Second}}
}

// Error is an error the RPC service returned.
type Error struct{ Class, Message string }

func (e *Error) Error() string { return "metasploit: " + e.Class + ": " + e.Message }

// Call runs method with args and returns the decoded response map.
func (c *Client) Call(ctx context.Context, method string, args ...any) (map[string]any, error) {
	tok, err := c.login(ctx, false)
	if err != nil {
		return nil, err
	}
	res, err := c.raw(ctx, append([]any{method, tok}, args...))
	var rpcErr *Error
	if errors.As(err, &rpcErr) && strings.Contains(strings.ToLower(rpcErr.Message), "token") {
		if tok, err = c.login(ctx, true); err != nil {
			return nil, err
		}
		return c.raw(ctx, append([]any{method, tok}, args...))
	}
	return res, err
}

func (c *Client) login(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && !force {
		return c.token, nil
	}
	res, err := c.raw(ctx, []any{"auth.login", c.user, c.pass})
	if err != nil {
		return "", err
	}
	tok, _ := res["token"].(string)
	if res["result"] != "success" || tok == "" {
		return "", errors.New("metasploit: login refused")
	}
	c.token = tok
	return tok, nil
}

func (c *Client) raw(ctx context.Context, call []any) (map[string]any, error) {
	body, err := msgpack.Marshal(call)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "binary/message-pack")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("metasploit: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var out any
	if err := msgpack.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("metasploit: unreadable response (HTTP %d): %w", resp.StatusCode, err)
	}
	m, ok := Normalize(out).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("metasploit: unexpected response (HTTP %d)", resp.StatusCode)
	}
	if e, _ := m["error"].(bool); e {
		class, _ := m["error_class"].(string)
		msg, _ := m["error_message"].(string)
		return nil, &Error{Class: class, Message: msg}
	}
	return m, nil
}

// Normalize turns a decoded MessagePack value into JSON-friendly Go values:
// byte strings become strings and every map gets string keys.
func Normalize(v any) any {
	switch x := v.(type) {
	case []byte:
		return string(x)
	case map[string]any:
		for k, e := range x {
			x[k] = Normalize(e)
		}
		return x
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(Normalize(k))] = Normalize(e)
		}
		return m
	case []any:
		for n, e := range x {
			x[n] = Normalize(e)
		}
		return x
	}
	return v
}
