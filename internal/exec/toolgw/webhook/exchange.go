package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// The token_exchange credential mode: OAuth 2.0 Token Exchange, RFC 8693.
//
// One POST per live call to the entry's token endpoint, through the executor's TLS client (no proxy, no
// redirect, no link-local, multicast or unspecified destination), form-encoded:
//
//	grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//	subject_token=<the subject assertion>&subject_token_type=urn:ietf:params:oauth:token-type:jwt
//	requested_token_type=urn:ietf:params:oauth:token-type:access_token
//	audience=<the entry's audience>&scope=<the entry's scope, when it names one>
//
// with the gateway's client credentials in HTTP Basic (RFC 6749 section 2.3.1): the entry's client_id and the
// secret STSClientSecretName names. The subject assertion is a JWT the gateway signs for this call alone
// (HS256, with the key SubjectKeySecretName names): iss the client id, sub the human the delegation check
// proved, aud the token endpoint, act the actors the delegation check proved (RFC 8693 section 4.1: act.sub
// the authenticated caller, whatever its type, and each prior grantee of the chain nested inside, none when a
// user acts for themselves), tid the tenant, the capability, tool version and action id, the SHA-256 of the
// callback's arguments member, a random jti, and an exp assertionTTL after iat.
//
// The answer is used only when it is a 200 JSON object of at most 64 KiB with an access_token of 16 bytes to
// 8 KiB in the RFC 6750 b64token form (so it goes into an Authorization: Bearer header as it is),
// issued_token_type access_token, token_type Bearer, an integer expires_in from 1 second to the mint TTL, and a
// scope, when it names one, of RFC 6749 scope syntax within the entry's. Anything else fails the call closed
// before the callback is sent: a 4xx other than 408 and 429 is ErrCredentialRefused, every other failure
// ErrCredentialUnavailable. Neither the request nor the answer is ever logged, and every error carries a fixed
// reason only. The token is concealed (toolgw.Call.Conceal) before it is returned.

const (
	grantExchange         = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeJWT               = "urn:ietf:params:oauth:token-type:jwt"
	typeAccess            = "urn:ietf:params:oauth:token-type:access_token"
	assertionTTL          = time.Minute
	maxTokenAnswerBytes   = 64 << 10
	maxAccessTokenBytes   = 8 << 10
	minAccessTokenBytes   = 16
	assertionHeaderBase64 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" // {"alg":"HS256","typ":"JWT"}
)

// accessTokenForm is RFC 6750's b64token: what an Authorization: Bearer header carries unquoted.
var accessTokenForm = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

// STSClientSecretName is the SecretProvider name of the gateway's client secret at the tool's token service.
func STSClientSecretName(tenantID, capability string) string {
	return "toolgw/webhook/" + tenantID + "/" + capability + "/sts-client-secret"
}

// SubjectKeySecretName is the SecretProvider name of the key that signs the tool's subject assertions (at
// least MinKeyBytes; the token service verifies with the same key).
func SubjectKeySecretName(tenantID, capability string) string {
	return "toolgw/webhook/" + tenantID + "/" + capability + "/subject-assertion-key"
}

// assertionClaims are the subject assertion's claims.
type assertionClaims struct {
	Issuer          string          `json:"iss"`
	Subject         string          `json:"sub"`
	Audience        string          `json:"aud"`
	IssuedAt        int64           `json:"iat"`
	Expiry          int64           `json:"exp"`
	ID              string          `json:"jti"`
	Actor           *assertionActor `json:"act,omitempty"`
	Tenant          string          `json:"tid"`
	Capability      string          `json:"capability"`
	ToolVersion     int             `json:"tool_version"`
	ActionID        string          `json:"action_id"`
	ArgumentsSHA256 string          `json:"args_sha256"`
}

// assertionActor is an RFC 8693 section 4.1 act claim: the current actor, and the prior one nested inside.
type assertionActor struct {
	Subject string          `json:"sub"`
	Actor   *assertionActor `json:"act,omitempty"`
}

// tokenAnswer is the token service's answer (RFC 8693 section 2.2.1). expires_in decodes as an integer only.
type tokenAnswer struct {
	AccessToken     string  `json:"access_token"`
	IssuedTokenType string  `json:"issued_token_type"`
	TokenType       string  `json:"token_type"`
	ExpiresIn       *int64  `json:"expires_in"`
	Scope           *string `json:"scope"`
}

func (b *broker) exchange(ctx context.Context, call toolgw.Call, entry CredentialEntry) (Credential, error) {
	subject, actors, ok := toolgw.DelegatedSubject(ctx)
	if !ok {
		return Credential{}, credentialFailure("subject_unproven", ErrSubjectUnproven)
	}
	clientSecret, err := call.Secret(ctx, STSClientSecretName(call.TenantID, call.Capability))
	if err != nil {
		return Credential{}, credentialFailure("client_secret_unavailable", ErrCredentialUnavailable)
	}
	key, err := call.Secret(ctx, SubjectKeySecretName(call.TenantID, call.Capability))
	if err != nil || len(key) < MinKeyBytes {
		return Credential{}, credentialFailure("subject_key_unavailable", ErrCredentialUnavailable)
	}
	now := b.clock.Now().UTC()
	assertion, err := b.subjectAssertion(call, entry, subject, actors, key, now)
	if err != nil {
		return Credential{}, credentialFailure("assertion_failed", ErrCredentialUnavailable)
	}
	form := url.Values{"grant_type": {grantExchange}, "subject_token": {assertion}, "subject_token_type": {typeJWT},
		"requested_token_type": {typeAccess}, "audience": {entry.Audience}}
	if entry.Scope != "" {
		form.Set("scope", entry.Scope)
	}
	reqCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, entry.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credential{}, credentialFailure("sts_unreachable", ErrCredentialUnavailable)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.SetBasicAuth(url.QueryEscape(entry.ClientID), url.QueryEscape(string(clientSecret)))
	resp, err := b.client.Do(req)
	if err != nil {
		return Credential{}, credentialFailure("sts_unreachable", ErrCredentialUnavailable)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTokenAnswerBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests {
		return Credential{}, credentialFailure("sts_rate_limited", ErrCredentialUnavailable)
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return Credential{}, credentialFailure("sts_refused", ErrCredentialRefused)
	}
	if resp.StatusCode != http.StatusOK {
		return Credential{}, credentialFailure("sts_failed", ErrCredentialUnavailable)
	}
	// The exchange's own timeout covers the body too: a read that fails (the timeout, a dropped connection) is
	// an unreachable token service. So is a read that ended after the deadline had passed: the transport may
	// report the cut-off body as a clean, empty end, which must not be taken for an answer.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenAnswerBytes+1))
	if err != nil || reqCtx.Err() != nil {
		return Credential{}, credentialFailure("sts_unreachable", ErrCredentialUnavailable) // the body did not arrive
	}
	if len(raw) > maxTokenAnswerBytes {
		return Credential{}, credentialFailure("sts_answer_invalid", ErrCredentialUnavailable)
	}
	credential, err := b.accept(entry, raw, now)
	if err != nil {
		return Credential{}, err
	}
	if !call.Conceal([]byte(credential.AccessToken)) {
		return Credential{}, credentialFailure("conceal_failed", ErrCredentialUnavailable)
	}
	return credential, nil
}

// accept checks the token service's answer and builds the credential.
func (b *broker) accept(entry CredentialEntry, raw []byte, now time.Time) (Credential, error) {
	var answer tokenAnswer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return Credential{}, credentialFailure("sts_answer_invalid", ErrCredentialUnavailable)
	}
	if len(answer.AccessToken) < minAccessTokenBytes || len(answer.AccessToken) > maxAccessTokenBytes ||
		!accessTokenForm.MatchString(answer.AccessToken) || answer.IssuedTokenType != typeAccess ||
		!strings.EqualFold(answer.TokenType, "bearer") {
		return Credential{}, credentialFailure("sts_answer_invalid", ErrCredentialUnavailable)
	}
	if answer.ExpiresIn == nil || *answer.ExpiresIn < 1 || *answer.ExpiresIn > int64(b.ttl/time.Second) {
		return Credential{}, credentialFailure("credential_ttl_refused", ErrCredentialUnavailable)
	}
	scope := entry.Scope
	if answer.Scope != nil {
		if *answer.Scope != "" && !scopeForm.MatchString(*answer.Scope) {
			return Credential{}, credentialFailure("sts_answer_invalid", ErrCredentialUnavailable)
		}
		if !scopeWithin(*answer.Scope, entry.Scope) {
			return Credential{}, credentialFailure("credential_scope_widened", ErrCredentialUnavailable)
		}
		scope = *answer.Scope
	}
	expires := now.Add(time.Duration(*answer.ExpiresIn) * time.Second)
	return Credential{Mode: decisionlog.CredentialModeTokenExchange, AccessToken: answer.AccessToken, TokenType: "Bearer",
		Audience: entry.Audience, Scope: scope, ExpiresAt: &expires}, nil
}

// scopeWithin reports whether every scope token of granted is one of requested's.
func scopeWithin(granted, requested string) bool {
	allowed := map[string]bool{}
	for _, token := range strings.Fields(requested) {
		allowed[token] = true
	}
	for _, token := range strings.Fields(granted) {
		if !allowed[token] {
			return false
		}
	}
	return true
}

// subjectAssertion signs the call's subject assertion (HS256). actors is the current actor first.
func (b *broker) subjectAssertion(call toolgw.Call, entry CredentialEntry, subject string, actors []string, key []byte, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := io.ReadFull(b.random, jti); err != nil {
		return "", err
	}
	// The arguments exactly as the callback body carries them (json.Marshal compacts them and escapes HTML).
	arguments, err := json.Marshal(call.Arguments)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(arguments)
	claims := assertionClaims{Issuer: entry.ClientID, Subject: subject, Audience: entry.TokenEndpoint, IssuedAt: now.Unix(),
		Expiry: now.Add(assertionTTL).Unix(), ID: hex.EncodeToString(jti), Tenant: call.TenantID, Capability: call.Capability,
		ToolVersion: call.ToolVersion, ActionID: call.ActionID, ArgumentsSHA256: hex.EncodeToString(digest[:])}
	// RFC 8693 section 4.1: the outermost act is the current actor, each prior actor nested inside it.
	for i := len(actors) - 1; i >= 0; i-- {
		claims.Actor = &assertionActor{Subject: actors[i], Actor: claims.Actor}
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := assertionHeaderBase64 + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
