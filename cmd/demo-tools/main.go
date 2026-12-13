// Command demo-tools is the mock tools server of the local demo.
// It stands behind the Tool Gateway's real webhook executor: the executor POSTs its
// HMAC-signed callback here and gets a deterministic, made-up tool output back. It makes no
// outbound call, keeps nothing between requests except the replay cache, and never logs
// anything taken from a request.
//
// Environment:
//
//	DEMO_TOOLS_ADDR              listen address (default 0.0.0.0:8444)
//	DEMO_TOOLS_SIGNING_KEY_FILE  file holding the callback signing key, at least 32 bytes
//	                             after surrounding white space is trimmed (required). It is
//	                             the same value the gateway reads as
//	                             toolgw/webhook/{tenant_id}/{capability}/signing-key under
//	                             its TOOLGW_SECRET_DIR, trimmed the same way.
//
// Routes:
//
//	GET  /healthz     200
//	POST /v1/execute  the webhook executor's callback (the executor URL of every demo tool)
//
// A callback is verified exactly as internal/exec/toolgw/webhook signs it (hmac.go there is
// the contract; this file's tests sign with that package and drive the real executor):
//
//	X-AGP-Timestamp  unix seconds, within five minutes of this server's clock
//	X-AGP-Nonce      32 lowercase hex characters, not seen before within the window
//	X-AGP-Signature  "v1=" + hex(HMAC-SHA256(key, "v1\n" + timestamp + "\n" + nonce + "\n" + body))
//
// A missing, malformed, stale, replayed or wrongly signed request is 401 and produces no
// output. The body is the executor's callback document; the answer depends only on its
// capability and arguments:
//
//	kb.search       {"query"}                   -> {"results":[{"title","snippet","url"} x3]}
//	repo.read_file  {"path"}                    -> {"path","content"}
//	billing.lookup  {"customer_id"} or {"account"} -> {"customer_id","plan","balance_micros","last_invoice"}
//	anything else                               -> 404
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	envAddr           = "DEMO_TOOLS_ADDR"
	envSigningKeyFile = "DEMO_TOOLS_SIGNING_KEY_FILE"
	defaultAddr       = "0.0.0.0:8444"

	// The signing contract of internal/exec/toolgw/webhook/hmac.go.
	headerTimestamp  = "X-AGP-Timestamp"
	headerNonce      = "X-AGP-Nonce"
	headerSignature  = "X-AGP-Signature"
	signatureVersion = "v1"
	minKeyBytes      = 32
	replayWindow     = 5 * time.Minute

	maxBodyBytes    = 1 << 20
	maxKeyFileBytes = 64 << 10
	nonceCapacity   = 100_000
	maxArgumentLen  = 512
)

var (
	nonceForm     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	timestampForm = regexp.MustCompile(`^[0-9]{1,12}$`)
	signatureForm = regexp.MustCompile(`^v1=[0-9a-f]{64}$`)
)

func main() {
	addr, key, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr: addr, Handler: newHandler(key, time.Now),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("demo-tools: mock tools for the local demo listening on %s", addr)
	if err = server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// loadConfig reads the listen address and the signing key. Errors name the variable, never
// the key.
func loadConfig(getenv func(string) string) (string, []byte, error) {
	addr := getenv(envAddr)
	if addr == "" {
		addr = defaultAddr
	}
	if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
		return "", nil, fmt.Errorf("demo-tools: %s must be host:port", envAddr)
	}
	path := getenv(envSigningKeyFile)
	if path == "" {
		return "", nil, fmt.Errorf("demo-tools: %s is required", envSigningKeyFile)
	}
	f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set signing key file env var, not request input
	if err != nil {
		return "", nil, fmt.Errorf("demo-tools: %s is unreadable", envSigningKeyFile)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil || len(raw) > maxKeyFileBytes {
		return "", nil, fmt.Errorf("demo-tools: %s is unreadable", envSigningKeyFile)
	}
	// The gateway's projected-secret provider trims the same file the same way.
	key := bytes.TrimSpace(raw)
	if len(key) < minKeyBytes {
		return "", nil, fmt.Errorf("demo-tools: %s must hold at least %d bytes", envSigningKeyFile, minKeyBytes)
	}
	return addr, key, nil
}

// newHandler is the whole server: the health route and the verified callback route.
func newHandler(key []byte, now func() time.Time) http.Handler {
	v := &verifier{key: key, now: now, nonces: map[string]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /v1/execute", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		switch err = v.verify(r.Header, body); {
		case errors.Is(err, errReplayCacheFull):
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		case err != nil:
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		execute(w, body)
	})
	return mux
}

var (
	errUnauthenticated = errors.New("demo-tools: callback not authenticated")
	errReplayCacheFull = errors.New("demo-tools: replay cache full")
)

// verifier authenticates callbacks and rejects replays (one per process).
type verifier struct {
	key []byte
	now func() time.Time

	mu     sync.Mutex
	nonces map[string]time.Time // nonce -> expiry
}

// single returns the one value of a header; absent or repeated is refused.
func single(h http.Header, name string) (string, bool) {
	values := h.Values(name)
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}

// verify checks, in the webhook package's order: header form, timestamp window, signature
// (constant time), then nonce uniqueness (recorded only after the signature verified).
func (v *verifier) verify(h http.Header, body []byte) error {
	ts, okTS := single(h, headerTimestamp)
	nonce, okNonce := single(h, headerNonce)
	sig, okSig := single(h, headerSignature)
	if !okTS || !okNonce || !okSig || !timestampForm.MatchString(ts) || !nonceForm.MatchString(nonce) || !signatureForm.MatchString(sig) {
		return errUnauthenticated
	}
	seconds, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errUnauthenticated
	}
	now := v.now()
	signedAt := time.Unix(seconds, 0)
	if signedAt.Before(now.Add(-replayWindow)) || signedAt.After(now.Add(replayWindow)) {
		return errUnauthenticated
	}
	presented, err := hex.DecodeString(sig[len(signatureVersion)+1:])
	if err != nil {
		return errUnauthenticated
	}
	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(signatureVersion + "\n" + ts + "\n" + nonce + "\n"))
	mac.Write(body)
	if !hmac.Equal(presented, mac.Sum(nil)) {
		return errUnauthenticated
	}
	return v.remember(nonce, now)
}

// remember records nonce until now + 2*window; one already present is a replay, and a full
// cache fails closed.
func (v *verifier) remember(nonce string, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if expiry, seen := v.nonces[nonce]; seen && now.Before(expiry) {
		return errUnauthenticated
	}
	if len(v.nonces) >= nonceCapacity {
		for n, expiry := range v.nonces {
			if !now.Before(expiry) {
				delete(v.nonces, n)
			}
		}
		if len(v.nonces) >= nonceCapacity {
			return errReplayCacheFull
		}
	}
	v.nonces[nonce] = now.Add(2 * replayWindow)
	return nil
}

// callback is the part of the executor's callback document this server reads.
type callback struct {
	Capability string          `json:"capability"`
	Arguments  json.RawMessage `json:"arguments"`
}

// execute answers one verified callback from its capability and arguments alone.
func execute(w http.ResponseWriter, body []byte) {
	var call callback
	if err := json.Unmarshal(body, &call); err != nil {
		writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		return
	}
	var tool func(json.RawMessage) (any, bool)
	switch call.Capability {
	case "kb.search":
		tool = kbSearch
	case "repo.read_file":
		tool = repoReadFile
	case "billing.lookup":
		tool = billingLookup
	default:
		writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "unknown capability")
		return
	}
	output, ok := tool(call.Arguments)
	if !ok {
		writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid arguments")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(output)
}

// argument reads one non-empty string argument of bounded length.
func argument(raw json.RawMessage, names ...string) (string, bool) {
	var args map[string]json.RawMessage
	if json.Unmarshal(raw, &args) != nil {
		return "", false
	}
	for _, name := range names {
		var value string
		if field, present := args[name]; present {
			if json.Unmarshal(field, &value) != nil || strings.TrimSpace(value) == "" || len(value) > maxArgumentLen {
				return "", false
			}
			return value, true
		}
	}
	return "", false
}

type searchResult struct {
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
	URL     string `json:"url"`
}

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

// slug is a URL-safe form of s (lowercase letters, digits and dashes, at most 40 characters).
func slug(s string) string {
	out := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		return "article"
	}
	return out
}

// kbSearch returns three knowledge-base hits built from the query.
func kbSearch(raw json.RawMessage) (any, bool) {
	query, ok := argument(raw, "query")
	if !ok {
		return nil, false
	}
	query = strings.Join(strings.Fields(query), " ")
	base := "https://kb.example.com/articles/" + slug(query)
	return map[string][]searchResult{"results": {
		{Title: "Overview: " + query, Snippet: "What \"" + query + "\" covers and when it applies. Demo knowledge base article 1 of 3.", URL: base + "-overview"},
		{Title: "How to: " + query, Snippet: "Step-by-step instructions for \"" + query + "\". Demo knowledge base article 2 of 3.", URL: base + "-how-to"},
		{Title: "Troubleshooting: " + query, Snippet: "Common problems with \"" + query + "\" and how to resolve them. Demo knowledge base article 3 of 3.", URL: base + "-troubleshooting"},
	}}, true
}

// repoFiles are the fixed contents of the demo repository; any other path gets a one-line
// placeholder that names it. Nothing is ever read from disk.
var repoFiles = map[string]string{
	"README.md":       "# Demo service\n\nA small service used by the agent-guard local demo.\n",
	"src/app.py":      "def handler(event):\n    return {\"status\": \"ok\", \"echo\": event}\n",
	"src/billing.py":  "def invoice_total(lines):\n    return sum(line[\"amount_micros\"] for line in lines)\n",
	"docs/runbook.md": "# Runbook\n\n1. Check the dashboard.\n2. Restart the worker.\n3. Page the owner.\n",
	"CONTRIBUTING.md": "# Contributing\n\nOpen a pull request; one reviewer approves; CI must pass.\n",
}

// repoReadFile returns the fixed content of a demo repository path.
func repoReadFile(raw json.RawMessage) (any, bool) {
	path, ok := argument(raw, "path")
	if !ok {
		return nil, false
	}
	content, known := repoFiles[path]
	if !known {
		content = "# " + path + "\n\nDemo placeholder content for this path.\n"
	}
	return struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}{path, content}, true
}

var billingPlans = []string{"starter", "team", "business", "enterprise"}

// billingLookup derives a made-up account from the customer id (argument customer_id, or
// account as the seeded demo tool names it).
func billingLookup(raw json.RawMessage) (any, bool) {
	customer, ok := argument(raw, "customer_id", "account")
	if !ok {
		return nil, false
	}
	sum := sha256.Sum256([]byte("demo-tools/billing/v1:" + customer))
	n := binary.BigEndian.Uint64(sum[:8])
	return struct {
		CustomerID    string `json:"customer_id"`
		Plan          string `json:"plan"`
		BalanceMicros int64  `json:"balance_micros"`
		LastInvoice   string `json:"last_invoice"`
	}{
		CustomerID:    customer,
		Plan:          billingPlans[n%uint64(len(billingPlans))],
		BalanceMicros: int64((n>>8)%50_000) * 10_000,
		LastInvoice:   fmt.Sprintf("INV-2026-%04d", (n>>32)%10_000),
	}, true
}

// writeError answers with a fixed code and message (the platform's ErrorV1 field names).
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": "", "details": []string{}})
}
