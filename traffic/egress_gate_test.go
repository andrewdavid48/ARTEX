package traffic

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEgressGate runs requests through the real proxy with an egress gate that
// allows one port and refuses the rest: a refused destination never receives a
// connection, over plain HTTP and over a CONNECT tunnel, with capture on and off.
func TestEgressGate(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Host]++
		mu.Unlock()
		io.WriteString(w, "ok")
	})
	allowed := httptest.NewServer(handler)
	defer allowed.Close()
	refused := httptest.NewServer(handler)
	defer refused.Close()
	refusedTLS := httptest.NewTLSServer(handler)
	defer refusedTLS.Close()

	port := func(raw string) int {
		u, _ := url.Parse(raw)
		_, p, _ := net.SplitHostPort(u.Host)
		n, _ := strconv.Atoi(p)
		return n
	}
	allowPort := port(allowed.URL)
	var seen []string
	tr, _, proxyURL := startProxy(t)
	tr.SetEgressGate(func(host string, p int) error {
		mu.Lock()
		seen = append(seen, host+":"+strconv.Itoa(p))
		mu.Unlock()
		if p == allowPort {
			return nil
		}
		return errors.New("not approved")
	})
	capture := true
	tr.SetCaptureCheck(func() bool { mu.Lock(); defer mu.Unlock(); return capture })

	pu, _ := url.Parse(proxyURL)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	get := func(u string) int {
		resp, err := client.Get(u)
		if err != nil {
			return -1
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	host := func(raw string) string { return strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://") }

	for _, on := range []bool{true, false} {
		mu.Lock()
		capture = on
		mu.Unlock()
		if code := get(allowed.URL + "/x"); code != 200 {
			t.Errorf("capture=%v: allowed destination status %d, want 200", on, code)
		}
		if code := get(refused.URL + "/x"); code == 200 {
			t.Errorf("capture=%v: refused destination answered 200", on)
		}
		if code := get(refusedTLS.URL + "/x"); code == 200 {
			t.Errorf("capture=%v: refused TLS destination answered 200", on)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits[host(refused.URL)] != 0 || hits[host(refusedTLS.URL)] != 0 {
		t.Errorf("a refused destination received requests: %v", hits)
	}
	if hits[host(allowed.URL)] != 2 {
		t.Errorf("allowed destination hits = %d, want 2", hits[host(allowed.URL)])
	}
	if len(seen) == 0 || !strings.HasPrefix(seen[0], "127.0.0.1:") {
		t.Errorf("gate saw %v, want host:port of the destinations", seen)
	}

	// Capture off records nothing: only the capture-on request to the allowed
	// destination is in the index.
	var rows []ExchangeMeta
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if rows, _ = tr.query(host(allowed.URL), "", "", 0, 10); len(rows) >= 1 {
			break
		}
	}
	time.Sleep(100 * time.Millisecond)
	rows, _ = tr.query(host(allowed.URL), "", "", 0, 10)
	if len(rows) != 1 {
		t.Errorf("recorded %d exchanges for the allowed destination, want 1 (capture on only)", len(rows))
	}
}
