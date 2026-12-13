// Package hybrid is the control side of the P5 hybrid split (N1): a tenant
// data-plane registry (human listener, admin only), and the two data-plane routes the
// data-plane chart's mTLS clients (internal/exec/hybrid.HTTPWorkPuller and HeartbeatPusher)
// call on the control API's data-plane mTLS listener:
//
//	POST /v1/hybrid/work-pull  the data plane's queued work, replay-safe HMAC-bound cursors
//	POST /v1/hybrid/heartbeat  liveness plus the running bundle and kill-snapshot digests
//
// Identity on the data-plane routes comes only from the verified client certificate (bound
// into the request context by the composition root through WithDataplane); a body tenant or
// data plane that differs, an unknown and a retired data plane are one indistinguishable 404.
// Work-pull never stores a response (N1-1): every request re-reads the queue and only
// a same-key, different-body request is refused (409). Enqueue is the exported seam for later
// producers; none exists yet, so work-pull returns empty batches. Each data plane's
// retention runs as its own Temporal schedule (internal/exec/temporal/hybridretention), ensured
// after registration and retried on that data plane's own heartbeat.
package hybrid

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

const (
	// Pack gates every route and the retention job.
	Pack kernel.PackID = hybridretention.Pack
	// CursorKeySecret names the work-pull cursor HMAC key in the SecretProvider.
	CursorKeySecret = "agp/hybrid/cursor-key" // #nosec G101 -- SecretProvider key name, not a credential
	// MinCursorKeyBytes is the shortest accepted cursor key (fail closed below it).
	MinCursorKeyBytes = 32
	// MaxBatch is the most items one work-pull returns.
	MaxBatch = 100
	// MaxClockSkew bounds a heartbeat's sent_at against server time.
	MaxClockSkew = 5 * time.Minute
	// RequestRetention is how long request records are kept before the retention prune.
	RequestRetention = 24 * time.Hour

	StateActive  = "active"
	StateRetired = "retired"

	// Request-record routes (hybrid_requests.route).
	RouteRegister  = "register"
	RouteWorkPull  = "work-pull"
	RouteHeartbeat = "heartbeat"

	// Defaults of the HYBRID_* settings.
	DefaultHeartbeatMinInterval = 10 * time.Second
	DefaultStaleAfter           = 60 * time.Second
	DefaultWorkRetention        = 7 * 24 * time.Hour
	// DefaultWorkLease is HYBRID_WORK_LEASE's default: a produced item expires
	// (is no longer delivered) this long after it was issued.
	DefaultWorkLease = 24 * time.Hour
	MinWorkLease     = 15 * time.Minute
	MaxWorkLease     = 7 * 24 * time.Hour

	listDefaultLimit = 50
	maxKeyLength     = 512
	maxPayloadRef    = 1024
	maxCapability    = 256
	maxDisplayName   = 128
)

var (
	ErrNotFound        = errors.New("not found")
	ErrInvalid         = errors.New("invalid request")
	ErrConflict        = errors.New("conflict")
	ErrForbidden       = errors.New("forbidden")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrRateLimited     = errors.New("rate limited")
	ErrUnavailable     = errors.New("unavailable")
)

var (
	uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// itemUUID is a work-item id: UUIDv7 (time ordered), or the producer's deterministic UUIDv8
	// (RFC 9562 §5.8). Widened for item ids (and so cursors) only.
	itemUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[78][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	capability = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	digest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	traceHex   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// requestKey is the charset of a stored Idempotency-Key (base64url cursors, RFC 3339
	// timestamps and data-plane ids all fit).
	requestKey = regexp.MustCompile(`^[A-Za-z0-9._:/=+-]+$`)
	keyLeak    = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)

	environments = map[string]bool{"local": true, "ci": true, "staging": true, "prod-saas": true, "dedicated": true,
		"hybrid-control": true, "hybrid-dp": true, "airgap": true}
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrRateLimited):
		return 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrRateLimited):
		return "too many requests"
	default:
		return "unavailable"
	}
}

// Config holds the HYBRID_* settings.
type Config struct {
	// HeartbeatMinInterval: at most one accepted heartbeat per data plane per interval.
	HeartbeatMinInterval time.Duration
	// StaleAfter: a data plane silent for longer is stale.
	StaleAfter time.Duration
	// WorkRetention: work items older than this are pruned.
	WorkRetention time.Duration
	// WorkLease: a produced item's lease (its expires_at = issued_at + WorkLease). Never above
	// WorkRetention, so a leased item is never pruned before its lease ends.
	WorkLease time.Duration
}

// DefaultConfig is every HYBRID_* setting at its spec default.
func DefaultConfig() Config {
	return Config{HeartbeatMinInterval: DefaultHeartbeatMinInterval, StaleAfter: DefaultStaleAfter, WorkRetention: DefaultWorkRetention,
		WorkLease: DefaultWorkLease}
}

// ConfigFromEnv reads HYBRID_HEARTBEAT_MIN_INTERVAL (1s..1h), HYBRID_STALE_AFTER (1s..24h, and
// greater than the heartbeat interval), HYBRID_WORK_RETENTION (1h..365d) and HYBRID_WORK_LEASE
// (15m..7d, and not above HYBRID_WORK_RETENTION); an unset value is its default,
// anything else invalid is an error (a start error for the binaries).
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := DefaultConfig()
	for _, s := range []struct {
		name     string
		into     *time.Duration
		min, max time.Duration
	}{
		{"HYBRID_HEARTBEAT_MIN_INTERVAL", &c.HeartbeatMinInterval, time.Second, time.Hour},
		{"HYBRID_STALE_AFTER", &c.StaleAfter, time.Second, 24 * time.Hour},
		{"HYBRID_WORK_RETENTION", &c.WorkRetention, time.Hour, 365 * 24 * time.Hour},
		{"HYBRID_WORK_LEASE", &c.WorkLease, MinWorkLease, MaxWorkLease},
	} {
		raw := getenv(s.name)
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d < s.min || d > s.max {
			return Config{}, fmt.Errorf("%s must be a duration between %s and %s", s.name, s.min, s.max)
		}
		*s.into = d
	}
	if c.StaleAfter <= c.HeartbeatMinInterval {
		return Config{}, errors.New("HYBRID_STALE_AFTER must exceed HYBRID_HEARTBEAT_MIN_INTERVAL")
	}
	if c.WorkLease > c.WorkRetention {
		return Config{}, errors.New("HYBRID_WORK_LEASE must not exceed HYBRID_WORK_RETENTION")
	}
	return c, nil
}

// Dataplane is one registry row as the API returns it.
type Dataplane struct {
	DataplaneID        string     `json:"dataplane_id"`
	DisplayName        string     `json:"display_name"`
	State              string     `json:"state"`
	LastHeartbeatAt    *time.Time `json:"last_heartbeat_at"`
	BundleDigest       *string    `json:"bundle_digest"`
	KillSnapshotDigest *string    `json:"kill_snapshot_digest"`
	Stale              bool       `json:"stale"`

	createdAt        time.Time
	retentionEnsured bool
}

// Page is one keyset page of the registry.
type Page struct {
	Items      []Dataplane `json:"items"`
	NextCursor string      `json:"next_cursor"`
}

// WorkItem is one queued unit of work for one data plane. PayloadRef, when set, is an object
// key under the tenant prefix; payload bytes never travel in an item. Descriptor is set only on
// an item stored before the data-plane split: Enqueue refuses one, and work-pull
// delivers a stored one unchanged. ExpiresAt, when set, is the item's lease end (zero: never
// expires).
type WorkItem struct {
	ID          string
	TenantID    string
	DataplaneID string
	Capability  string
	Environment string
	IssuedAt    time.Time
	PayloadRef  string
	Descriptor  json.RawMessage
	ExpiresAt   time.Time
}

// PulledItem is one pulled item of work on the wire (api/openapi/fragments/p5-hybrid.yaml). descriptor,
// expires_at and payload_ref are present only when the item carries them.
type PulledItem struct {
	ID          string          `json:"id"`
	Capability  string          `json:"capability"`
	Environment string          `json:"environment"`
	IssuedAt    time.Time       `json:"issued_at"`
	Descriptor  json.RawMessage `json:"descriptor,omitempty"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	PayloadRef  string          `json:"payload_ref,omitempty"`
}

// PullResult is the work-pull response.
type PullResult struct {
	Items      []PulledItem `json:"items"`
	NextCursor string       `json:"next_cursor"`
}

// PullInput is the work-pull body.
type PullInput struct {
	TenantID, DataplaneID, Cursor string
}

// HeartbeatInput is the heartbeat body.
type HeartbeatInput struct {
	DataplaneID        string
	SentAt             time.Time
	BundleDigest       string
	KillSnapshotDigest string
}

// RegisterInput is the registration body.
type RegisterInput struct {
	DataplaneID, DisplayName string
}

// ValidDataplaneID is the data-plane chart's hybrid.dataplaneID rule as the control API's
// certificate identity accepts it.
func ValidDataplaneID(id string) bool { return hybridretention.ValidDataplaneID(id) }

func validDisplayName(s string) bool {
	if s == "" || len([]rune(s)) > maxDisplayName {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// Stale reports whether a data plane last heard at last is stale at now (never heard: stale).
func Stale(last *time.Time, now time.Time, after time.Duration) bool {
	return last == nil || now.Sub(*last) > after
}

// rateAllowed reports whether a new heartbeat at now respects the minimum interval after the
// last accepted one (a clock that went backwards is refused).
func rateAllowed(last *time.Time, now time.Time, minInterval time.Duration) bool {
	return last == nil || now.Sub(*last) >= minInterval
}

// heartbeatKey is the only accepted heartbeat Idempotency-Key: <dataplane_id>:<sent_at> with
// sent_at in UTC RFC 3339 (nanosecond) form, as internal/exec/hybrid derives it.
func heartbeatKey(dataplaneID string, sentAt time.Time) string {
	return dataplaneID + ":" + sentAt.UTC().Format(time.RFC3339Nano)
}

// validRequestKey checks a data-plane Idempotency-Key: bounded, safe charset, and prefixed by
// the data plane's own id so request records stay attributable to one data plane.
func validRequestKey(key, dataplaneID string) bool {
	return len(key) <= maxKeyLength && requestKey.MatchString(key) && strings.HasPrefix(key, dataplaneID+":")
}

func hashOf(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		sum := sha256.Sum256([]byte(p))
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func pullHash(in PullInput) string {
	return hashOf(RouteWorkPull, in.TenantID, in.DataplaneID, in.Cursor)
}

func heartbeatHash(in HeartbeatInput) string {
	return hashOf(RouteHeartbeat, in.DataplaneID, in.SentAt.UTC().Format(time.RFC3339Nano), in.BundleDigest, in.KillSnapshotDigest)
}

// registerHash is the registration request hash; it depends only on the immutable
// (dataplane_id, display_name), so the data plane's retention prune can attribute its own
// registration record.
func registerHash(dataplaneID, displayName string) string {
	return hashOf(RouteRegister, dataplaneID, displayName)
}

// Cursor: base64url (no padding) of the 16 bytes of the last delivered item id followed by
// an HMAC-SHA256 tag over the v1 domain label, tenant, data plane and id (cursorMAC).
const cursorLen = 16 + sha256.Size

func cursorMAC(key []byte, tenantID, dataplaneID string, id []byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range [][]byte{[]byte("agp.hybrid.cursor.v1"), []byte(tenantID), []byte(dataplaneID), id} {
		// Length-prefixed (decimal) so no two field splits collide.
		_, _ = fmt.Fprintf(m, "%d:", len(p))
		m.Write(p)
	}
	return m.Sum(nil)
}

func uuidBytes(id string) ([]byte, bool) {
	if !itemUUID.MatchString(id) {
		return nil, false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	return b, err == nil && len(b) == 16
}

func uuidString(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// encodeCursor returns the opaque cursor for the last delivered item id.
func encodeCursor(key []byte, tenantID, dataplaneID, id string) string {
	raw, ok := uuidBytes(id)
	if !ok {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(append(raw, cursorMAC(key, tenantID, dataplaneID, raw)...))
}

// decodeCursor verifies a cursor for (tenant, data plane) and returns its item id ("" for the
// empty first-pull cursor). Anything tampered, truncated or foreign is ErrInvalid.
func decodeCursor(key []byte, tenantID, dataplaneID, cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	if len(cursor) != base64.RawURLEncoding.EncodedLen(cursorLen) {
		return "", ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(raw) != cursorLen {
		return "", ErrInvalid
	}
	if !hmac.Equal(raw[16:], cursorMAC(key, tenantID, dataplaneID, raw[:16])) {
		return "", ErrInvalid
	}
	id := uuidString(raw[:16])
	if !itemUUID.MatchString(id) {
		return "", ErrInvalid
	}
	return id, nil
}

// Actor is the trusted human caller of the registry routes; it must originate from upstream
// authentication (the composition root's bridge).
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
	PrincipalType                                                              platformv1.PrincipalTypeV1
}

type actorKey struct{}

// WithActor binds the registry caller.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || a.Role == "" || !uuidV7.MatchString(a.PrincipalID) || !uuidV7.MatchString(a.RequestID) ||
		!traceHex.MatchString(a.TraceID) || !spanHex.MatchString(a.SpanID) || strings.Trim(a.TraceID, "0") == "" ||
		strings.Trim(a.SpanID, "0") == "" || !environments[a.Environment] {
		return Actor{}, false
	}
	return a, true
}

type dataplaneKey struct{}

type dataplaneIdentity struct{ TenantID, DataplaneID string }

// WithDataplane binds the verified certificate identity of a data-plane request. Only the
// composition root calls it, from the data-plane listener's certificate check.
func WithDataplane(ctx context.Context, tenantID, dataplaneID string) context.Context {
	return context.WithValue(ctx, dataplaneKey{}, dataplaneIdentity{TenantID: tenantID, DataplaneID: dataplaneID})
}

func dataplaneFrom(ctx context.Context) (dataplaneIdentity, bool) {
	id, ok := ctx.Value(dataplaneKey{}).(dataplaneIdentity)
	if !ok || !uuidV7.MatchString(id.TenantID) || !ValidDataplaneID(id.DataplaneID) {
		return dataplaneIdentity{}, false
	}
	return id, true
}
