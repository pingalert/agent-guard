package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// The credential broker (as the user accepted it in). It replaces the
// labelled stub mint of. Each live call carries one credential to the customer's executor, in
// the callback's "credential" member, and the call's decision rows record its mode (policy_decisions
// credential_mode and standing, shared migration 0029; the gateway asks Executor.CredentialMode before the
// allowed row):
//
//   - token_exchange: an OAuth 2.0 token exchange (RFC 8693) at the security token service the tool's entry
//     names (exchange.go): an access token for one audience and scope, for the human the gateway's delegation
//     check proved (toolgw.DelegatedSubject), bound to the call's capability, arguments and action, and living
//     at most the mint TTL (five minutes at most). Not standing.
//   - static: the executor uses a credential it holds itself (the legacy case). Every tool the credentials
//     configuration does not name is static. Nothing is minted; the rows say standing.
//   - dynamic_secret (lease.go): a secret Vault leases for this call alone (a secrets engine path the
//     tool's entry names, such as database/creds/<role>), living at most the mint TTL, and revoked once the
//     call is over, whatever its outcome. Not standing.
//
// A minted token or leased secret is a secret: never logged, never in a decision row, an audit row or an error, and scrubbed
// from the model-visible response (toolgw.Call.Conceal). Every failure to mint fails the call closed before
// anything is sent to the executor.

// MaxMintTTL caps the lifetime of a minted credential.
const MaxMintTTL = 5 * time.Minute

// DefaultMintTTL is the default cap (TOOLGW_WEBHOOK_MINT_TTL_SECONDS).
const DefaultMintTTL = time.Minute

const (
	// maxCredentialEntries bounds the credentials configuration.
	maxCredentialEntries = 1000
	// maxCredentialField bounds an audience or a scope.
	maxCredentialField = 512
)

var (
	clientIDForm = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
	// audienceForm is one visible ASCII word; scopeForm is RFC 6749's scope (scope-tokens, single spaces).
	audienceForm = regexp.MustCompile(`^[\x21-\x7e]+$`)
	scopeForm    = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*$`)
)

// Credential is what a callback carries in its "credential" member. A static credential is
// {"mode":"static","standing":true}: the executor uses its own. A token-exchange credential carries the minted
// access token, its type, audience, scope and expiry. A dynamic-secret credential carries the leased secret's
// members (Secret) and the lease's expiry. It redacts itself under every fmt verb and in slog: only its JSON
// encoding, inside the signed callback body, holds the token or the secret. leaseID, never encoded, is the
// lease the executor revokes after the call.
type Credential struct {
	Mode        string            `json:"mode"`
	Standing    bool              `json:"standing"`
	AccessToken string            `json:"access_token,omitempty"`
	TokenType   string            `json:"token_type,omitempty"`
	Audience    string            `json:"audience,omitempty"`
	Scope       string            `json:"scope,omitempty"`
	Secret      map[string]string `json:"secret,omitempty"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`

	leaseID string
}

// Format prints the mode and the standing flag only, whatever the verb.
func (c Credential) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "webhook.Credential{mode:%s standing:%t}", c.Mode, c.Standing)
}

// LogValue is the mode and the standing flag only.
func (c Credential) LogValue() slog.Value {
	return slog.GroupValue(slog.String("mode", c.Mode), slog.Bool("standing", c.Standing))
}

// CredentialEntry configures the credential of one tenant's tool (TOOLGW_WEBHOOK_BROKER). Mode is
// token_exchange, dynamic_secret or static; a static entry names nothing else. A token_exchange entry names its
// token service's https endpoint, the gateway's client id there, and the audience and (optionally) the scope of
// the token it asks for. The client secret and the subject assertion key are secrets, resolved per call
// (STSClientSecretName, SubjectKeySecretName). A dynamic_secret entry names only the Vault path of its secret
// (SecretPath, vault.ValidLeasePath), which no other tenant's entry may name.
type CredentialEntry struct {
	TenantID      string `json:"tenant_id"`
	Capability    string `json:"capability"`
	Mode          string `json:"mode"`
	TokenEndpoint string `json:"token_endpoint,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	Audience      string `json:"audience,omitempty"`
	Scope         string `json:"scope,omitempty"`
	SecretPath    string `json:"secret_path,omitempty"`
}

// ParseCredentials reads the credentials configuration: one JSON object {"tools": [entry, ...]}, nothing else,
// no unknown member, at most maxCredentialEntries entries, each valid and each (tenant, tool) once. Its errors
// name the entry's position and field, never a value.
func ParseCredentials(raw []byte) ([]CredentialEntry, error) {
	var doc struct {
		Tools []CredentialEntry `json:"tools"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("webhook: credentials: not one JSON object of known members")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("webhook: credentials: data after the object")
	}
	if err := checkEntries(doc.Tools); err != nil {
		return nil, err
	}
	return doc.Tools, nil
}

// checkEntries validates every entry and refuses a repeated (tenant, tool) or more than maxCredentialEntries.
func checkEntries(entries []CredentialEntry) error {
	if len(entries) > maxCredentialEntries {
		return errors.New("webhook: credentials: more than " + strconv.Itoa(maxCredentialEntries) + " entries")
	}
	seen := make(map[string]bool, len(entries))
	paths := make(map[string]string, len(entries))
	for i, entry := range entries {
		if err := checkEntry(entry); err != nil {
			return fmt.Errorf("webhook: credentials: entry %d: %w", i, err)
		}
		key := entry.TenantID + "/" + entry.Capability
		if seen[key] {
			return fmt.Errorf("webhook: credentials: entry %d: tenant and capability repeated", i)
		}
		seen[key] = true
		if entry.SecretPath == "" {
			continue
		}
		if tenant, ok := paths[entry.SecretPath]; ok && tenant != entry.TenantID {
			return fmt.Errorf("webhook: credentials: entry %d: secret_path named by another tenant", i)
		}
		paths[entry.SecretPath] = entry.TenantID
	}
	return nil
}

func checkEntry(entry CredentialEntry) error {
	if !tenantForm.MatchString(entry.TenantID) || !capabilityForm.MatchString(entry.Capability) {
		return errors.New("tenant_id or capability invalid")
	}
	switch entry.Mode {
	case decisionlog.CredentialModeStatic:
		if entry.TokenEndpoint != "" || entry.ClientID != "" || entry.Audience != "" || entry.Scope != "" || entry.SecretPath != "" {
			return errors.New("a static entry names nothing else")
		}
		return nil
	case decisionlog.CredentialModeTokenExchange:
		if entry.SecretPath != "" {
			return errors.New("a token_exchange entry names no secret_path")
		}
	case decisionlog.CredentialModeDynamicSecret:
		if entry.TokenEndpoint != "" || entry.ClientID != "" || entry.Audience != "" || entry.Scope != "" {
			return errors.New("a dynamic_secret entry names its secret_path only")
		}
		if !vault.ValidLeasePath(entry.SecretPath) {
			return errors.New("secret_path invalid")
		}
		return nil
	default:
		return errors.New("mode invalid")
	}
	u, err := url.Parse(entry.TokenEndpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		strings.ContainsAny(entry.TokenEndpoint, "#?") {
		return errors.New("token_endpoint must be an https URL with no user, query or fragment")
	}
	if !clientIDForm.MatchString(entry.ClientID) {
		return errors.New("client_id invalid")
	}
	if len(entry.Audience) > maxCredentialField || !audienceForm.MatchString(entry.Audience) {
		return errors.New("audience invalid")
	}
	if entry.Scope != "" && (len(entry.Scope) > maxCredentialField || !scopeForm.MatchString(entry.Scope)) {
		return errors.New("scope invalid")
	}
	return nil
}

// CredentialBroker gives each live call its credential.
type CredentialBroker interface {
	// Mode names, without I/O, the credential mode of call: what its decision rows record.
	Mode(call toolgw.Call) string
	// Mint returns the credential of one live call, or a *CredentialError that fails the call closed before
	// anything is sent. Neither carries a secret into a log or an error.
	Mint(ctx context.Context, call toolgw.Call) (Credential, error)
}

var (
	// ErrCredentialUnavailable: no credential could be minted (a secret missing or short, the token service or
	// Vault unreachable, failing or answering something unusable). Nothing is sent to the executor.
	ErrCredentialUnavailable = errors.New("webhook: credential unavailable")
	// ErrCredentialRefused: the token service refused the exchange (a 4xx), or Vault refused the gateway's
	// identity or policy for the secret. Nothing is sent.
	ErrCredentialRefused = errors.New("webhook: credential refused by the token service")
	// ErrSubjectUnproven: a token exchange needs the human the delegation check proved; this call has none
	// (agp.identity is off for the tenant). Nothing is sent.
	ErrSubjectUnproven = errors.New("webhook: no proven subject for a token exchange")
)

// CredentialError is a failed mint: a fixed reason, which the executor logs, and its sentinel. It never
// carries a token, a secret or the token service's answer.
type CredentialError struct {
	Reason string
	Err    error
}

func (e *CredentialError) Error() string { return "webhook: credential " + e.Reason }
func (e *CredentialError) Unwrap() error { return e.Err }

func credentialFailure(reason string, err error) error {
	return &CredentialError{Reason: reason, Err: err}
}

// broker is the CredentialBroker of an Executor: its entries by tenant and tool, the executor's TLS
// client (no proxy, no redirect, blocked destinations refused) for the token service, and the lease source of
// the dynamic_secret mode (useLeases).
type broker struct {
	entries map[string]CredentialEntry
	leases  LeaseSource
	client  *http.Client
	clock   Clock
	random  io.Reader
	ttl     time.Duration
	timeout time.Duration
}

var _ CredentialBroker = (*broker)(nil)

func newBroker(entries []CredentialEntry, client *http.Client, clock Clock, random io.Reader, ttl, timeout time.Duration) (*broker, error) {
	if ttl == 0 {
		ttl = DefaultMintTTL
	}
	if ttl < time.Second || ttl > MaxMintTTL {
		return nil, errors.New("webhook: mint ttl must be in [1s, 5m]")
	}
	if err := checkEntries(entries); err != nil {
		return nil, err
	}
	b := &broker{entries: make(map[string]CredentialEntry, len(entries)), client: client, clock: clock, random: random, ttl: ttl, timeout: timeout}
	for _, entry := range entries {
		b.entries[entry.TenantID+"/"+entry.Capability] = entry
	}
	return b, nil
}

// Mode is the entry's mode, static for a tool with no entry.
func (b *broker) Mode(call toolgw.Call) string {
	if entry, ok := b.entries[call.TenantID+"/"+call.Capability]; ok {
		return entry.Mode
	}
	return decisionlog.CredentialModeStatic
}

// Mint gives a static call its labelled standing credential, a token_exchange call a minted token and a
// dynamic_secret call a leased secret.
func (b *broker) Mint(ctx context.Context, call toolgw.Call) (Credential, error) {
	switch b.Mode(call) {
	case decisionlog.CredentialModeStatic:
		return Credential{Mode: decisionlog.CredentialModeStatic, Standing: true}, nil
	case decisionlog.CredentialModeTokenExchange:
		return b.exchange(ctx, call, b.entries[call.TenantID+"/"+call.Capability])
	case decisionlog.CredentialModeDynamicSecret:
		return b.lease(ctx, call, b.entries[call.TenantID+"/"+call.Capability])
	}
	return Credential{}, credentialFailure("mode_unavailable", ErrCredentialUnavailable)
}
