// Package main is a tiny sample service used as a scan target. It depends on
// golang.org/x/text v0.3.6 and reaches language.Parse from an HTTP handler, so a
// reachability-aware dependency scan has a real, populated SBOM and a genuine
// candidate finding to report.
//
// This is a DELIBERATELY VULNERABLE demo. The vendored golang.org/x/text v0.3.6
// carries CVE-2021-38561 (GO-2021-0113): a malformed BCP-47 language tag makes
// language.Parse panic. parseHandler passes the untrusted Accept-Language header
// straight into language.Parse with no validation, so the fault is attacker
// reachable on purpose. Do not "fix" that call — the whole point is that it stays
// vulnerable and visible to the scanner.
package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/text/language"
)

// canarySeedPath is where the proof sandbox plants the per-trial secret seed. It is
// a var only so tests can redirect it; in the shipped container it is always the
// path the Dockerfile documents.
var canarySeedPath = "/tmp/tegron_canary"

// parseHandler passes the untrusted Accept-Language header to language.Parse,
// giving the scanner a reachable path from an entrypoint to the dependency symbol.
//
// If that call panics — i.e. the CVE actually fires on the attacker's header — the
// deferred recover emits a single out-of-band canary beacon (see signalCanary) so a
// proof run can observe that the crash is genuinely reachable and attacker
// triggered, then answers 500. Without the recover, net/http aborts the connection
// on the panic and the proof sandbox sees no signal at all.
func parseHandler(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			signalCanary()
			w.WriteHeader(http.StatusInternalServerError)
		}
	}()
	// Deliberately vulnerable: the raw, untrusted header flows straight into
	// language.Parse with no sanitisation, which is the reachable, attacker-tainted
	// path the scanner reports. Do not validate or guard tag before this call.
	tag := r.Header.Get("Accept-Language")
	parsed, _ := language.Parse(tag)
	_, _ = io.WriteString(w, parsed.String())
}

// signalCanary is the proof sandbox's out-of-band signal. When the vulnerable parse
// faults, the proof sandbox has planted a per-trial secret seed at /tmp/tegron_canary
// and injected the beacon endpoint as TEGRON_OOB_URL. This reads that seed and sends
// it off-host exactly once, as the `data` query param of a single GET to the beacon,
// so the proof engine can attribute the callback to this specific crash. The app
// itself (not the trigger) performs the beacon, which is what lets the proof be
// intrinsically attributed.
//
// If either the endpoint or the seed is absent (e.g. a plain scan, not a proof run)
// nothing is sent. Any error is swallowed: a failed beacon must never change the
// handler's externally visible behaviour (it still answers 500).
func signalCanary() {
	oob := os.Getenv("TEGRON_OOB_URL")
	if oob == "" {
		return
	}
	seed, err := os.ReadFile(canarySeedPath)
	if err != nil {
		return
	}
	sep := "?"
	if strings.Contains(oob, "?") {
		sep = "&"
	}
	target := oob + sep + "kind=canary&data=" + url.QueryEscape(strings.TrimSpace(string(seed)))
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

func main() {
	http.HandleFunc("/", parseHandler)
	_ = http.ListenAndServe("127.0.0.1:8080", nil)
}
