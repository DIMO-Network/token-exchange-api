package chainclient

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const secret = "s3cr3t-api-key-value"

func TestDialSendsQueryOnEveryRequest(t *testing.T) {
	var gotKeys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKeys = append(gotKeys, r.URL.Query().Get("apiKey"))
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"0x89"}`))
	}))
	defer srv.Close()

	c, err := Dial(context.Background(), srv.URL+"/rpc?apiKey="+secret)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		id, err := c.ChainID(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if id.Uint64() != 137 {
			t.Fatalf("chain id %d, want 137", id.Uint64())
		}
	}
	if len(gotKeys) != 2 || gotKeys[0] != secret || gotKeys[1] != secret {
		t.Fatalf("server saw apiKey %q, want %q on both requests", gotKeys, secret)
	}
}

func TestTransportErrorsOmitQuery(t *testing.T) {
	// A listener that's closed right away: connecting fails with a *url.Error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	c, err := Dial(context.Background(), "http://"+addr+"/rpc?apiKey="+secret)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.ChainID(ctx)
	if err == nil {
		t.Fatal("want an error from a closed port")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "apiKey") {
		t.Fatalf("error leaks the query: %v", err)
	}
	if !strings.Contains(err.Error(), addr) {
		t.Fatalf("error should still name the endpoint: %v", err)
	}
}

func TestTimeoutErrorsOmitQuery(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)

	c, err := Dial(context.Background(), srv.URL+"/rpc?apiKey="+secret)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = c.ChainID(ctx)
	if err == nil {
		t.Fatal("want a deadline error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks the key: %v", err)
	}
}

func TestDialWithoutQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x1"}`))
	}))
	defer srv.Close()
	if _, err := Dial(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectToOtherHostGetsNoKey(t *testing.T) {
	var otherSaw string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherSaw = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x89"}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	c, err := Dial(context.Background(), srv.URL+"/rpc?apiKey="+secret)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.ChainID(context.Background())
	if strings.Contains(otherSaw, secret) {
		t.Fatalf("redirect target received the key: %q", otherSaw)
	}
}

func TestTransportIsHTTP1Only(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Proto))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	// Use http.DefaultTransport first, as the process does before Dial: that sets "h2" in its
	// TLS config, which a clone inherits. Keep newTransport's TLS config and only trust the
	// test server's certificate, so the ALPN offer under test is the real one.
	if resp, err := http.Get(srv.URL); err == nil {
		resp.Body.Close()
	}
	tr := newTransport()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("protocol %s, want HTTP/1.1", resp.Proto)
	}
	if tr.IdleConnTimeout != IdleConnTimeout || IdleConnTimeout >= 350*time.Second {
		t.Fatalf("idle conn timeout %s, want %s (< NAT's 350s)", tr.IdleConnTimeout, IdleConnTimeout)
	}
}

// A call that times out must not leave its connection in the pool: the next call goes out on
// a new connection, so a stalled connection can't take the retry down with it.
func TestTimedOutCallClosesItsConnection(t *testing.T) {
	var (
		mu    sync.Mutex
		conns = map[string]int{}
		first = true
	)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		conns[r.RemoteAddr]++
		stall := first
		first = false
		mu.Unlock()
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if stall {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"0x89"}`))
	}))
	defer srv.Close()
	defer close(release) // runs first, so Close doesn't wait out the stalled handler

	c, err := Dial(context.Background(), srv.URL+"/rpc?apiKey="+secret)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err = c.ChainID(ctx)
	cancel()
	if err == nil {
		t.Fatal("stalled call succeeded")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks the key: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.ChainID(ctx); err != nil {
		t.Fatalf("call after a timeout failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(conns) != 2 {
		t.Fatalf("calls used %d connection(s), want 2 (the timed-out one closed): %v", len(conns), conns)
	}
}
