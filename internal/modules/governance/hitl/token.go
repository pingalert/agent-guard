package hitl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// One-shot capability token (CapabilityTokenV1). Approving an ApprovalRequest lets the
// HITL workflow mint exactly one token for exactly the approved Tool Gateway call:
//
//	hitl1.<base64url(claims JSON)>.<base64url(HMAC-SHA256(key, "hitl1.<claims>"))>
//
// The key is resolved through the P0 SecretProvider (TokenKeySecretName, >= 32 bytes) on
// every mint and redeem, so rotation needs no restart. The claims bind tenant, requester
// principal, the resumed action_id, capability, tool version, resource, environment and
// the canonical arguments digest, plus a short expiry (DefaultTokenTTL, at most
// MaxTokenTTL). The token itself is never stored or logged: the TokenStore holds only
// hitl:token:{jti} = "<use_count>:<sha256(token)>" with TTL = exp, and redemption is one
// atomic compare-and-set of use_count 0 -> 1, so of any number of concurrent redemptions
// exactly one wins. Redeem fails closed: a malformed, forged (constant-time MAC check),
// expired, revoked, mismatched or reused token is a deny reason; a missing key or an
// unreachable store is ErrTokenUnavailable (the gateway answers 503), never an allow.
//
// The Tool Gateway (internal/exec/toolgw ApprovalGateHook) calls Redeem through an
// injected function: internal/exec may not import internal/modules, and Binding mirrors
// toolgw.TokenBinding field for field so the process wiring converts one into the other.

const (
	// TokenPrefix versions the token format.
	TokenPrefix = "hitl1"
	// TokenKeySecretName is the SecretProvider name of the HMAC key.
	TokenKeySecretName = "hitl/capability-token-key"
	// DefaultTokenTTL is the lifetime of a minted token.
	DefaultTokenTTL = 2 * time.Minute
	// MaxTokenTTL bounds WithTokenTTL.
	MaxTokenTTL = 10 * time.Minute

	// Redeem deny reasons (fixed, audit-safe strings).
	ReasonReused   = "approval_reused"
	ReasonInvalid  = "approval_invalid"
	ReasonExpired  = "approval_expired"
	ReasonMismatch = "approval_mismatch"

	tokenVersion  = "1"
	minKeyBytes   = 32
	maxTokenBytes = 4096
	maxClockSkew  = 30 * time.Second
	tokenKeySpace = "hitl:token:"
)

var (
	// ErrTokenUnavailable: the key or the token store could not be used (fail closed, 503).
	ErrTokenUnavailable = errors.New("hitl: capability token dependency unavailable")
	// ErrTokenInvalidBinding: a mint was asked for an action it cannot bind.
	ErrTokenInvalidBinding = errors.New("hitl: capability token binding invalid")
)

// Binding is the exact Tool Gateway call a token authorizes (mirrors toolgw.TokenBinding).
type Binding struct {
	TenantID     string
	PrincipalID  string
	ActionID     string
	Capability   string
	ToolVersion  int
	ResourceType string
	ResourceID   string
	Environment  string
	Arguments    json.RawMessage
}

// TokenResource is the bound envelope resource.
type TokenResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// CapabilityTokenV1 is the signed claim set. use_count is not a claim (a signed value
// cannot change): it lives in the TokenStore record and moves 0 -> 1 exactly once.
type CapabilityTokenV1 struct {
	Version     string        `json:"v"`
	JTI         string        `json:"jti"`
	TenantID    string        `json:"tenant_id"`
	ApprovalID  string        `json:"approval_id"`
	PrincipalID string        `json:"principal_id"`
	ActionID    string        `json:"action_id"`
	Capability  string        `json:"capability"`
	ToolVersion int           `json:"tool_version"`
	Resource    TokenResource `json:"resource"`
	Environment string        `json:"environment"`
	ArgsSHA256  string        `json:"args_sha256"`
	IssuedAt    int64         `json:"iat"`
	Exp         int64         `json:"exp"`
}

// ConsumeResult is the outcome of one atomic use_count 0 -> 1 attempt.
type ConsumeResult int

const (
	// Unknown: no such token (never stored, revoked, or past its TTL).
	Unknown ConsumeResult = iota
	// Consumed: this call moved use_count 0 -> 1 and may execute.
	Consumed
	// Reused: use_count was already 1.
	Reused
)

// TokenStore holds hitl:token:{jti} = "<use_count>:<sha256>" with TTL = exp.
type TokenStore interface {
	// Put stores use_count 0 for a new jti; an existing jti is an error.
	Put(ctx context.Context, jti, digest string, ttl time.Duration) error
	// Consume atomically moves use_count 0 -> 1 when the digest matches.
	Consume(ctx context.Context, jti, digest string) (ConsumeResult, error)
	// Revoke deletes the record; a later Consume is Unknown.
	Revoke(ctx context.Context, jti string) error
}

// Tokens mints and redeems CapabilityTokenV1.
type Tokens struct {
	secrets secrets.SecretProvider
	store   TokenStore
	now     func() time.Time
	ttl     time.Duration
	ids     func() (string, error)
}

// TokenOption configures Tokens.
type TokenOption func(*Tokens)

// WithTokenClock replaces the wall clock (tests).
func WithTokenClock(now func() time.Time) TokenOption { return func(t *Tokens) { t.now = now } }

// WithTokenTTL sets the token lifetime (0 < ttl <= MaxTokenTTL).
func WithTokenTTL(ttl time.Duration) TokenOption { return func(t *Tokens) { t.ttl = ttl } }

// NewTokens requires a SecretProvider and a TokenStore.
func NewTokens(provider secrets.SecretProvider, store TokenStore, opts ...TokenOption) (*Tokens, error) {
	if provider == nil || store == nil {
		return nil, errors.New("hitl: tokens need a SecretProvider and a TokenStore")
	}
	t := &Tokens{secrets: provider, store: store, now: time.Now, ttl: DefaultTokenTTL, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(t)
	}
	if t.ttl <= 0 || t.ttl > MaxTokenTTL || t.now == nil {
		return nil, errors.New("hitl: token TTL must be in (0, MaxTokenTTL]")
	}
	return t, nil
}

func (t *Tokens) key(ctx context.Context) ([]byte, error) {
	key, err := t.secrets.Get(ctx, TokenKeySecretName)
	if err != nil || len(key) < minKeyBytes {
		return nil, ErrTokenUnavailable
	}
	return key, nil
}

func sign(key []byte, head string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(head))
	return mac.Sum(nil)
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func validBinding(b Binding) bool {
	return types.Valid(types.TenantID(b.TenantID)) && types.Valid(types.PrincipalID(b.PrincipalID)) && types.Valid(types.PrincipalID(b.ActionID)) &&
		capabilityName.MatchString(b.Capability) && b.ToolVersion >= 1 && resourceType.MatchString(b.ResourceType) &&
		types.Valid(types.PrincipalID(b.ResourceID)) && validEnvironment(b.Environment)
}

// Mint creates the one token for approvalID bound to b, stores its digest with TTL = exp
// and returns the token (to be sent once, in a header, to the gateway) and its claims.
func (t *Tokens) Mint(ctx context.Context, approvalID string, b Binding) (string, CapabilityTokenV1, error) {
	if !types.Valid(types.PrincipalID(approvalID)) || !validBinding(b) {
		return "", CapabilityTokenV1{}, ErrTokenInvalidBinding
	}
	args, err := ArgumentsDigest(b.Arguments)
	if err != nil {
		return "", CapabilityTokenV1{}, ErrTokenInvalidBinding
	}
	key, err := t.key(ctx)
	if err != nil {
		return "", CapabilityTokenV1{}, err
	}
	jti, err := t.ids()
	if err != nil || !types.Valid(types.PrincipalID(jti)) {
		return "", CapabilityTokenV1{}, ErrTokenUnavailable
	}
	now := t.now().UTC()
	claims := CapabilityTokenV1{
		Version: tokenVersion, JTI: jti, TenantID: b.TenantID, ApprovalID: approvalID, PrincipalID: b.PrincipalID,
		ActionID: b.ActionID, Capability: b.Capability, ToolVersion: b.ToolVersion,
		Resource: TokenResource{Type: b.ResourceType, ID: b.ResourceID}, Environment: b.Environment, ArgsSHA256: args,
		IssuedAt: now.Unix(), Exp: now.Add(t.ttl).Unix(),
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", CapabilityTokenV1{}, ErrTokenUnavailable
	}
	head := TokenPrefix + "." + base64.RawURLEncoding.EncodeToString(raw)
	token := head + "." + base64.RawURLEncoding.EncodeToString(sign(key, head))
	if err = t.store.Put(ctx, jti, tokenDigest(token), t.ttl); err != nil {
		return "", CapabilityTokenV1{}, ErrTokenUnavailable
	}
	return token, claims, nil
}

// Redeem verifies token for exactly b and consumes it. "" means this call is the one
// allowed use; any other reason is a deny; an error is a dependency failure (503).
func (t *Tokens) Redeem(ctx context.Context, token string, b Binding) (string, error) {
	reason, _, err := t.RedeemApproval(ctx, token, b)
	return reason, err
}

// RedeemApproval is Redeem that also names the approval the token was minted for (: the
// gateway records it on the decision rows of the call the token released). The approval id is
// returned only with the reason "": it comes from the claims whose MAC was just verified, and
// only for the one call that consumed the token. Every refusal returns "".
func (t *Tokens) RedeemApproval(ctx context.Context, token string, b Binding) (reason, approvalID string, err error) {
	if len(token) == 0 || len(token) > maxTokenBytes {
		return ReasonInvalid, "", nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != TokenPrefix {
		return ReasonInvalid, "", nil
	}
	rawClaims, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return ReasonInvalid, "", nil
	}
	mac, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return ReasonInvalid, "", nil
	}
	key, err := t.key(ctx)
	if err != nil {
		return "", "", err
	}
	if !hmac.Equal(mac, sign(key, parts[0]+"."+parts[1])) {
		return ReasonInvalid, "", nil
	}
	claims, ok := parseClaims(rawClaims)
	if !ok {
		return ReasonInvalid, "", nil
	}
	now := t.now().UTC()
	if claims.IssuedAt > now.Add(maxClockSkew).Unix() || claims.Exp <= claims.IssuedAt || claims.Exp-claims.IssuedAt > int64(MaxTokenTTL/time.Second) {
		return ReasonInvalid, "", nil
	}
	if now.Unix() >= claims.Exp {
		return ReasonExpired, "", nil
	}
	args, err := ArgumentsDigest(b.Arguments)
	if err != nil || claims.TenantID != b.TenantID || claims.PrincipalID != b.PrincipalID || claims.ActionID != b.ActionID ||
		claims.Capability != b.Capability || claims.ToolVersion != b.ToolVersion || claims.Resource.Type != b.ResourceType ||
		claims.Resource.ID != b.ResourceID || claims.Environment != b.Environment || claims.ArgsSHA256 != args {
		return ReasonMismatch, "", nil
	}
	result, err := t.store.Consume(ctx, claims.JTI, tokenDigest(token))
	if err != nil {
		return "", "", ErrTokenUnavailable
	}
	switch result {
	case Consumed:
		return "", claims.ApprovalID, nil
	case Reused:
		return ReasonReused, "", nil
	}
	return ReasonInvalid, "", nil
}

// Revoke deletes the token record so it can never be consumed.
func (t *Tokens) Revoke(ctx context.Context, jti string) error {
	if !types.Valid(types.PrincipalID(jti)) {
		return ErrTokenInvalidBinding
	}
	if err := t.store.Revoke(ctx, jti); err != nil {
		return ErrTokenUnavailable
	}
	return nil
}

// parseClaims is strict: one JSON object, known fields only, every field well-formed.
func parseClaims(raw []byte) (CapabilityTokenV1, bool) {
	var c CapabilityTokenV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return CapabilityTokenV1{}, false
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return CapabilityTokenV1{}, false
	}
	if c.Version != tokenVersion || !types.Valid(types.PrincipalID(c.JTI)) || !types.Valid(types.PrincipalID(c.ApprovalID)) ||
		len(c.ArgsSHA256) != 64 || !validBinding(Binding{TenantID: c.TenantID, PrincipalID: c.PrincipalID, ActionID: c.ActionID,
		Capability: c.Capability, ToolVersion: c.ToolVersion, ResourceType: c.Resource.Type, ResourceID: c.Resource.ID, Environment: c.Environment}) {
		return CapabilityTokenV1{}, false
	}
	return c, true
}

// ArgumentsDigest is the SHA-256 of the canonical form of one JSON object: keys sorted,
// no insignificant whitespace, numbers kept as their exact text. Duplicate keys, trailing
// data and anything but an object are rejected (a duplicate could read differently to the
// gateway's schema check and to the executor).
func ArgumentsDigest(raw json.RawMessage) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := canonicalValue(dec, 0)
	if err != nil {
		return "", err
	}
	if _, isObject := value.(map[string]any); !isObject {
		return "", errArguments
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return "", errArguments
	}
	out, err := json.Marshal(value)
	if err != nil {
		return "", errArguments
	}
	sum := sha256.Sum256(out)
	return hex.EncodeToString(sum[:]), nil
}

var errArguments = errors.New("hitl: arguments must be one JSON object without duplicate keys")

func canonicalValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errArguments
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errArguments
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				key, ok := keyTok.(string)
				if err != nil || !ok {
					return nil, errArguments
				}
				if _, dup := obj[key]; dup {
					return nil, errArguments
				}
				if obj[key], err = canonicalValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			if end, err := dec.Token(); err != nil || end != json.Delim('}') {
				return nil, errArguments
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				item, err := canonicalValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			if end, err := dec.Token(); err != nil || end != json.Delim(']') {
				return nil, errArguments
			}
			return arr, nil
		}
		return nil, errArguments
	default:
		return v, nil
	}
}

// ValkeyTokenStore keeps hitl:token:{jti} on the shared Valkey client. It never
// retries: a Consume whose reply was lost must not be replayed (the replay would read use_count 1
// and deny, which is fail-closed but wrong), so a lost reply is an error.
type ValkeyTokenStore struct {
	client *valkey.Client
}

// NewValkeyTokenStore requires an address and the AUTH password; it builds a plain-TCP client
// (tests and local tools). Binaries use NewValkeyTokenStoreWithClient.
func NewValkeyTokenStore(addr, password string) (*ValkeyTokenStore, error) {
	if strings.TrimSpace(addr) == "" || password == "" {
		return nil, errors.New("hitl: valkey address and password are required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, errors.New("hitl: valkey address and password are required")
	}
	return NewValkeyTokenStoreWithClient(client)
}

// NewValkeyTokenStoreWithClient requires a client that authenticates.
func NewValkeyTokenStoreWithClient(client *valkey.Client) (*ValkeyTokenStore, error) {
	if !client.Authenticated() {
		return nil, errors.New("hitl: valkey client with AUTH is required")
	}
	return &ValkeyTokenStore{client: client}, nil
}

// consumeScript is the atomic use_count 0 -> 1 compare-and-set (KEEPTTL keeps exp).
const consumeScript = `local v = redis.call('GET', KEYS[1])
if not v then return 0 end
if v == '0:' .. ARGV[1] then redis.call('SET', KEYS[1], '1:' .. ARGV[1], 'KEEPTTL') return 1 end
if v == '1:' .. ARGV[1] then return 2 end
return 0`

func validDigest(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func (v *ValkeyTokenStore) Put(ctx context.Context, jti, digest string, ttl time.Duration) error {
	if !types.Valid(types.PrincipalID(jti)) || !validDigest(digest) || ttl < time.Millisecond {
		return ErrTokenInvalidBinding
	}
	reply, isNil, err := v.call(ctx, "SET", tokenKeySpace+jti, "0:"+digest, "PX", strconv.FormatInt(ttl.Milliseconds(), 10), "NX")
	if err != nil || isNil || reply != "OK" {
		return ErrTokenUnavailable
	}
	return nil
}

func (v *ValkeyTokenStore) Consume(ctx context.Context, jti, digest string) (ConsumeResult, error) {
	if !types.Valid(types.PrincipalID(jti)) || !validDigest(digest) {
		return Unknown, nil
	}
	reply, _, err := v.call(ctx, "EVAL", consumeScript, "1", tokenKeySpace+jti, digest)
	if err != nil {
		return Unknown, ErrTokenUnavailable
	}
	switch reply {
	case "1":
		return Consumed, nil
	case "2":
		return Reused, nil
	case "0":
		return Unknown, nil
	}
	return Unknown, ErrTokenUnavailable
}

func (v *ValkeyTokenStore) Revoke(ctx context.Context, jti string) error {
	if !types.Valid(types.PrincipalID(jti)) {
		return ErrTokenInvalidBinding
	}
	if _, _, err := v.call(ctx, "DEL", tokenKeySpace+jti); err != nil {
		return ErrTokenUnavailable
	}
	return nil
}

// call sends one command once (no retry) and returns a simple, integer or bulk reply and whether
// it was nil; an error reply or any other reply is an error.
func (v *ValkeyTokenStore) call(ctx context.Context, args ...string) (string, bool, error) {
	reply, err := v.client.Do(ctx, args...)
	if err != nil {
		return "", false, err
	}
	switch reply.Kind {
	case valkey.KindSimple, valkey.KindInt:
		return reply.Str, false, nil
	case valkey.KindBulk:
		if reply.Null {
			return "", true, nil
		}
		if len(reply.Str) > maxTokenBytes {
			return "", false, errors.New("hitl: malformed valkey bulk reply")
		}
		return reply.Str, false, nil
	}
	return "", false, errors.New("hitl: unexpected valkey reply")
}
