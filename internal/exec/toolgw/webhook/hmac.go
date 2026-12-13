package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Callback signing.
//
// Every callback carries three headers:
//
//	X-AGP-Timestamp  unix seconds (decimal) at signing time
//	X-AGP-Nonce      32 lowercase hex characters (128 random bits), unique per attempt
//	X-AGP-Signature  "v1=" + hex(HMAC-SHA256(key, "v1\n" + timestamp + "\n" + nonce + "\n" + body))
//
// The key is the per-tenant, per-tool signing key resolved through the P0 SecretProvider.
// A receiver verifies with Verifier: the timestamp must be within the replay window, the
// signature must match (constant-time) the current or the previous (rotation overlap)
// key, and the nonce must not have been seen within the window. Nonces are recorded only
// after the signature verified, so a forger cannot burn a legitimate nonce.
const (
	HeaderTimestamp      = "X-AGP-Timestamp"
	HeaderNonce          = "X-AGP-Nonce"
	HeaderSignature      = "X-AGP-Signature"
	HeaderIdempotencyKey = "X-AGP-Idempotency-Key"

	signatureVersion = "v1"
	// MinKeyBytes is the shortest accepted signing key (256 bits).
	MinKeyBytes = 32
	// DefaultReplayWindow bounds timestamp skew/age and nonce retention.
	DefaultReplayWindow = 5 * time.Minute
	// MaxReplayWindow is the largest configurable window.
	MaxReplayWindow = 15 * time.Minute
	// DefaultNonceCapacity bounds the nonce cache; a full cache fails closed.
	DefaultNonceCapacity = 100_000
	maxCallbackBytes     = 1 << 20
)

var (
	// ErrMissingSignature: a signing header is absent.
	ErrMissingSignature = errors.New("webhook: signature headers missing")
	// ErrMalformedSignature: a signing header does not have the required form.
	ErrMalformedSignature = errors.New("webhook: signature headers malformed")
	// ErrStaleTimestamp: the timestamp is outside the replay window (old or future-dated).
	ErrStaleTimestamp = errors.New("webhook: timestamp outside replay window")
	// ErrBadSignature: no configured key produces the presented signature.
	ErrBadSignature = errors.New("webhook: signature mismatch")
	// ErrReplayed: the nonce was already accepted within the replay window.
	ErrReplayed = errors.New("webhook: replayed callback")
	// ErrKeysUnavailable: no usable verification key could be loaded (fail closed).
	ErrKeysUnavailable = errors.New("webhook: signing keys unavailable")
	// ErrNonceCacheFull: the replay cache is at capacity (fail closed).
	ErrNonceCacheFull = errors.New("webhook: replay cache full")
	// ErrWeakKey: a signing key shorter than MinKeyBytes.
	ErrWeakKey = errors.New("webhook: signing key too short")
)

var (
	nonceForm     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	timestampForm = regexp.MustCompile(`^[0-9]{1,12}$`)
	signatureForm = regexp.MustCompile(`^v1=[0-9a-f]{64}$`)
)

// NewNonce reads 128 bits from r (crypto/rand in production) as 32 hex characters.
func NewNonce(r io.Reader) (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", errors.New("webhook: nonce source failed")
	}
	return hex.EncodeToString(buf), nil
}

func mac(key []byte, timestamp, nonce string, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signatureVersion + "\n" + timestamp + "\n" + nonce + "\n"))
	m.Write(body)
	return m.Sum(nil)
}

// Sign returns the X-AGP-Signature value for body at ts with nonce.
func Sign(key []byte, ts time.Time, nonce string, body []byte) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrWeakKey
	}
	if !nonceForm.MatchString(nonce) || ts.Unix() < 0 {
		return "", ErrMalformedSignature
	}
	return signatureVersion + "=" + hex.EncodeToString(mac(key, strconv.FormatInt(ts.Unix(), 10), nonce, body)), nil
}

// SignRequest sets the three signing headers on h.
func SignRequest(h http.Header, key []byte, ts time.Time, nonce string, body []byte) error {
	sig, err := Sign(key, ts, nonce, body)
	if err != nil {
		return err
	}
	h.Set(HeaderTimestamp, strconv.FormatInt(ts.Unix(), 10))
	h.Set(HeaderNonce, nonce)
	h.Set(HeaderSignature, sig)
	return nil
}

// KeySource yields the keys a receiver accepts, current first. It is read on every
// verification, so rotating a key is a SecretProvider write with no restart.
type KeySource interface {
	VerificationKeys(ctx context.Context) ([][]byte, error)
}

// SecretKeySource reads the current key (required) and the previous key (optional,
// present only during a rotation overlap) through the P0 SecretProvider.
type SecretKeySource struct {
	Provider secrets.SecretProvider
	Current  string
	Previous string
}

func (s SecretKeySource) VerificationKeys(ctx context.Context) ([][]byte, error) {
	if s.Provider == nil || s.Current == "" {
		return nil, ErrKeysUnavailable
	}
	current, err := s.Provider.Get(ctx, s.Current)
	if err != nil || len(current) < MinKeyBytes {
		return nil, ErrKeysUnavailable
	}
	keys := [][]byte{current}
	if s.Previous != "" {
		// A missing previous key is the normal, non-overlap state; a weak one is ignored.
		if previous, err := s.Provider.Get(ctx, s.Previous); err == nil && len(previous) >= MinKeyBytes {
			keys = append(keys, previous)
		}
	}
	return keys, nil
}

// VerifierConfig configures a Verifier. Keys and Window are required.
type VerifierConfig struct {
	Keys          KeySource
	Window        time.Duration
	Now           func() time.Time
	NonceCapacity int
}

// Verifier authenticates signed callbacks and rejects replays. It is safe for concurrent
// use; the nonce cache is per Verifier (one per receiving process).
type Verifier struct {
	keys     KeySource
	window   time.Duration
	now      func() time.Time
	capacity int

	mu     sync.Mutex
	nonces map[string]time.Time // nonce -> expiry
}

// NewVerifier validates cfg.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.Keys == nil {
		return nil, errors.New("webhook: verifier needs a key source")
	}
	if cfg.Window <= 0 || cfg.Window > MaxReplayWindow {
		return nil, errors.New("webhook: replay window must be in (0, 15m]")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NonceCapacity <= 0 {
		cfg.NonceCapacity = DefaultNonceCapacity
	}
	return &Verifier{keys: cfg.Keys, window: cfg.Window, now: cfg.Now, capacity: cfg.NonceCapacity, nonces: map[string]time.Time{}}, nil
}

func single(h http.Header, name string) (string, error) {
	values := h.Values(name)
	switch {
	case len(values) == 0 || values[0] == "":
		return "", ErrMissingSignature
	case len(values) > 1:
		return "", ErrMalformedSignature
	}
	return values[0], nil
}

// Verify authenticates one callback. Order: header form, timestamp window, signature
// (constant time, current then previous key), then nonce uniqueness. Errors are the
// package sentinels and never contain header values.
func (v *Verifier) Verify(ctx context.Context, h http.Header, body []byte) error {
	ts, err := single(h, HeaderTimestamp)
	if err != nil {
		return err
	}
	nonce, err := single(h, HeaderNonce)
	if err != nil {
		return err
	}
	sig, err := single(h, HeaderSignature)
	if err != nil {
		return err
	}
	if !timestampForm.MatchString(ts) || !nonceForm.MatchString(nonce) || !signatureForm.MatchString(sig) {
		return ErrMalformedSignature
	}
	seconds, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrMalformedSignature
	}
	now := v.now()
	signedAt := time.Unix(seconds, 0)
	if signedAt.Before(now.Add(-v.window)) || signedAt.After(now.Add(v.window)) {
		return ErrStaleTimestamp
	}
	presented, err := hex.DecodeString(sig[len(signatureVersion)+1:])
	if err != nil {
		return ErrMalformedSignature
	}
	keys, err := v.keys.VerificationKeys(ctx)
	if err != nil || len(keys) == 0 {
		return ErrKeysUnavailable
	}
	matched := false
	for _, key := range keys {
		// Every key is compared (no early exit) with a constant-time comparison.
		if hmac.Equal(presented, mac(key, ts, nonce, body)) {
			matched = true
		}
	}
	if !matched {
		return ErrBadSignature
	}
	return v.remember(nonce, now)
}

// remember records nonce until now + 2*window (covering the full accepted timestamp
// range). A nonce already present is a replay; a full cache fails closed.
func (v *Verifier) remember(nonce string, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if expiry, ok := v.nonces[nonce]; ok && now.Before(expiry) {
		return ErrReplayed
	}
	if len(v.nonces) >= v.capacity {
		for n, expiry := range v.nonces {
			if !now.Before(expiry) {
				delete(v.nonces, n)
			}
		}
		if len(v.nonces) >= v.capacity {
			return ErrNonceCacheFull
		}
	}
	v.nonces[nonce] = now.Add(2 * v.window)
	return nil
}

// Middleware verifies each request before next runs: an unauthenticated or replayed
// callback is 401 ErrorV1 and a key-store or replay-cache failure is 503 ErrorV1, in both
// cases before any side effect. The verified body is handed to next unchanged.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxCallbackBytes+1))
		if err != nil || len(body) > maxCallbackBytes {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		if err = v.Verify(r.Context(), r.Header, body); err != nil {
			if errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrNonceCacheFull) {
				writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
				return
			}
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		requestID = ""
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
