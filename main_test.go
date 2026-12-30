package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// oobRecorder stands in for the proof sandbox's out-of-band beacon endpoint: it
// records the `data` query param of every callback the handler makes.
type oobRecorder struct {
	mu   sync.Mutex
	data []string
}

func (o *oobRecorder) handler(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.data = append(o.data, r.URL.Query().Get("data"))
	o.mu.Unlock()
}

func (o *oobRecorder) calls() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.data...)
}

// plantSeed points canarySeedPath at a throwaway file holding the given secret.
func plantSeed(t *testing.T, secret string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tegron_canary")
	if err := os.WriteFile(p, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("plant seed: %v", err)
	}
	old := canarySeedPath
	canarySeedPath = p
	t.Cleanup(func() { canarySeedPath = old })
}

// request drives parseHandler once with the given Accept-Language header and
// returns the response status code.
func request(t *testing.T, header string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if header != "" {
		req.Header.Set("Accept-Language", header)
	}
	rec := httptest.NewRecorder()
	parseHandler(rec, req)
	resp := rec.Result()
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

const craftedHeader = "en-t-en-orm" // malformed BCP-47 tag that faults x/text v0.3.6 (CVE-2021-38561)

// TestCraftedHeaderBeaconsSeedOnce is the behaviour of the recover-and-beacon handler: the crafted
// header crashes language.Parse, the handler recovers, beacons the seed exactly
// once, and answers 500. It fails on a handler without them (no recover, no beacon).
func TestCraftedHeaderBeaconsSeedOnce(t *testing.T) {
	const secret = "seed-abc123"
	rec := &oobRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	t.Cleanup(srv.Close)
	t.Setenv("TEGRON_OOB_URL", srv.URL)
	plantSeed(t, secret)

	if got := request(t, craftedHeader); got != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", got)
	}
	calls := rec.calls()
	if len(calls) != 1 {
		t.Fatalf("callbacks = %d, want exactly 1", len(calls))
	}
	if calls[0] != secret {
		t.Fatalf("callback data = %q, want seed %q", calls[0], secret)
	}
}

// TestOrdinaryHeaderNoBeacon: a well-formed header parses fine, so no crash, no
// callback, and a 200.
func TestOrdinaryHeaderNoBeacon(t *testing.T) {
	rec := &oobRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	t.Cleanup(srv.Close)
	t.Setenv("TEGRON_OOB_URL", srv.URL)
	plantSeed(t, "seed-abc123")

	if got := request(t, "en-US"); got != http.StatusOK {
		t.Fatalf("status = %d, want 200", got)
	}
	if calls := rec.calls(); len(calls) != 0 {
		t.Fatalf("callbacks = %d, want 0", len(calls))
	}
}

// TestCraftedHeaderNoEndpointNoBeacon: with TEGRON_OOB_URL unset the crash still
// recovers to a 500, but nothing is sent off-host.
func TestCraftedHeaderNoEndpointNoBeacon(t *testing.T) {
	rec := &oobRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	t.Cleanup(srv.Close)
	t.Setenv("TEGRON_OOB_URL", "") // empty is treated as unset by the handler
	plantSeed(t, "seed-abc123")

	if got := request(t, craftedHeader); got != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", got)
	}
	if calls := rec.calls(); len(calls) != 0 {
		t.Fatalf("callbacks = %d, want 0 when endpoint unset", len(calls))
	}
}
