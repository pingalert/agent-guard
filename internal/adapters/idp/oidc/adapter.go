package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity"
)

type Config struct {
	Issuer     string
	ClientID   string
	SecretName string
	// ExtraScopes are requested after openid profile email, in order (ParseExtraScopes's rule).
	ExtraScopes []string
	HTTPClient  *http.Client
	Now         func() time.Time
}

type Adapter struct {
	issuer     string
	clientID   string
	secretName string
	scope      string
	http       *http.Client
	now        func() time.Time
	secrets    secrets.SecretProvider
	mu         sync.Mutex
	discovery  *providerMetadata
}

type providerMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func New(cfg Config, provider secrets.SecretProvider) (*Adapter, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.SecretName == "" || provider == nil {
		return nil, errors.New("oidc issuer, client, and secret provider are required")
	}
	issuer := strings.TrimRight(cfg.Issuer, "/")
	if _, err := url.Parse(issuer); err != nil {
		return nil, err
	}
	if err := checkExtraScopes(cfg.ExtraScopes); err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Adapter{
		issuer: issuer, clientID: cfg.ClientID, secretName: cfg.SecretName,
		scope: strings.Join(append(append([]string(nil), defaultScopes...), cfg.ExtraScopes...), " "),
		http:  cfg.HTTPClient, now: now, secrets: provider,
	}, nil
}

func (a *Adapter) Begin(state, nonce, redirectURI string) (identity.BeginResult, error) {
	meta, err := a.load(context.Background())
	if err != nil {
		return identity.BeginResult{}, identity.ErrUnavailable
	}
	verifier, err := randomRaw()
	if err != nil {
		return identity.BeginResult{}, identity.ErrUnavailable
	}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", a.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", a.scope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	return identity.BeginResult{Location: meta.AuthorizationEndpoint + "?" + q.Encode(), Verifier: verifier}, nil
}

func (a *Adapter) Finish(ctx context.Context, in identity.FinishInput) (identity.IdentityClaims, error) {
	if in.Verifier == "" || in.RedirectURI == "" {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	meta, err := a.load(ctx)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnavailable
	}
	secret, err := a.secrets.Get(ctx, a.secretName)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnavailable
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", in.Code)
	form.Set("redirect_uri", in.RedirectURI)
	form.Set("client_id", a.clientID)
	form.Set("client_secret", string(secret))
	form.Set("code_verifier", in.Verifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := a.client().Do(req)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnavailable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	var token struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil || token.IDToken == "" {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	return a.verify(ctx, meta, token.IDToken, in.Nonce)
}

func (a *Adapter) verify(ctx context.Context, meta *providerMetadata, raw, nonce string) (identity.IdentityClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg == "" || header.Alg == "none" || strings.HasPrefix(header.Alg, "HS") {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	keys, err := a.jwks(ctx, meta.JWKSURI)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnavailable
	}
	// The JWKS verifier is shared with the Tool Gateway's trusted issuers; login
	// keeps the one-key set without a kid.
	if err := keys.Verify(header.Alg, header.Kid, parts[0]+"."+parts[1], parts[2], jwks.VerifyOptions{AllowMissingKid: true}); err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	if stringClaim(claims, "iss") != meta.Issuer {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	aud := audienceClaim(claims["aud"])
	if !contains(aud, a.clientID) {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	gotNonce := stringClaim(claims, "nonce")
	if gotNonce == "" || gotNonce != nonce {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	now := a.now()
	if exp, ok := numeric(claims["exp"]); !ok || now.After(time.Unix(exp, 0).Add(30*time.Second)) {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	if nbf, ok := numeric(claims["nbf"]); ok && now.Add(30*time.Second).Before(time.Unix(nbf, 0)) {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	rawTenant, tenantPresent := claims["tenant_id"]
	tenant, _ := rawTenant.(string)
	return identity.IdentityClaims{
		Issuer: meta.Issuer, Subject: stringClaim(claims, "sub"), TenantID: tenant, TenantClaimPresent: tenantPresent,
		Groups: groupClaim(claims["groups"]), Nonce: gotNonce, Audience: aud, UserName: userNameClaim(claims),
		DisplayName: displayNameClaim(claims),
	}, nil
}

// displayNameClaim is the name the UI shows for the session: the trimmed name, else
// preferred_username (often an email at a real IdP). A claim that is not a string, is blank, is
// longer than 256 bytes, is not valid UTF-8 or holds a control or format character is skipped;
// neither usable gives "".
func displayNameClaim(claims map[string]any) string {
	for _, key := range []string{"name", "preferred_username"} {
		value, ok := claims[key].(string)
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 256 || !utf8.ValidString(value) || strings.IndexFunc(value, controlOrFormat) >= 0 {
			continue
		}
		return value
	}
	return ""
}

// controlOrFormat is a control (Cc) or format (Cf) character, such as a bidi override or a
// zero-width mark, neither of which belongs in a displayed name.
func controlOrFormat(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// userNameClaim is the login name the SCIM gate may match: the trimmed,
// lower-cased preferred_username, else email. The first claim present with a non-blank value
// decides; a non-string value or one longer than 256 bytes gives "" (never the other claim).
func userNameClaim(claims map[string]any) string {
	for _, key := range []string{"preferred_username", "email"} {
		raw, ok := claims[key]
		if !ok {
			continue
		}
		value, ok := raw.(string)
		if !ok {
			return ""
		}
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if len(value) > 256 {
			return ""
		}
		return value
	}
	return ""
}

func (a *Adapter) load(ctx context.Context) (*providerMetadata, error) {
	a.mu.Lock()
	cached := a.discovery
	a.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	meta, err := fetchMetadata(ctx, a.client(), a.issuer)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.discovery = meta
	a.mu.Unlock()
	return meta, nil
}

// Discovery failures of CheckDiscovery. Their texts are fixed: never a URL, a response body or the IdP's own error.
var (
	ErrDiscoveryUnreachable = errors.New("oidc discovery: unreachable")
	ErrDiscoveryMalformed   = errors.New("oidc discovery: malformed")
	ErrDiscoveryIssuer      = errors.New("oidc discovery: issuer mismatch")
)

// CheckDiscovery fetches issuer's discovery document once, under the rules the login path applies (load): HTTP
// 200, at most 1 MiB of JSON, the issuer equal to the configured one (trailing "/" trimmed), and the authorization,
// token and JWKS endpoints on the issuer's origin; redirects stay on that origin. client nil is
// http.DefaultClient; the caller bounds the time through ctx. The error is one of the three fixed errors above.
func CheckDiscovery(ctx context.Context, client *http.Client, issuer string) error {
	issuer = strings.TrimRight(issuer, "/")
	_, err := fetchMetadata(ctx, originClient(client, issuer), issuer)
	return err
}

// maxDiscoveryBytes caps the discovery document; a longer one is read short and fails as malformed JSON.
const maxDiscoveryBytes = 1 << 20

// fetchMetadata is the discovery fetch and validation shared by load and CheckDiscovery.
func fetchMetadata(ctx context.Context, client *http.Client, issuer string) (*providerMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, ErrDiscoveryUnreachable
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrDiscoveryUnreachable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes))
	if err != nil {
		return nil, ErrDiscoveryUnreachable
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrDiscoveryMalformed
	}
	var meta providerMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, ErrDiscoveryMalformed
	}
	meta.Issuer = strings.TrimRight(meta.Issuer, "/")
	if meta.Issuer != issuer {
		return nil, ErrDiscoveryIssuer
	}
	for _, endpoint := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint, meta.JWKSURI} {
		if err := sameOrigin(issuer, endpoint); err != nil {
			return nil, ErrDiscoveryMalformed
		}
	}
	return &meta, nil
}

func (a *Adapter) jwks(ctx context.Context, endpoint string) (jwks.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return jwks.Set{}, err
	}
	resp, err := a.client().Do(req)
	if err != nil {
		return jwks.Set{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return jwks.Set{}, errors.New("jwks failed")
	}
	return jwks.Parse(body, 0)
}

func (a *Adapter) client() *http.Client { return originClient(a.http, a.issuer) }

// originClient is a copy of base (nil: http.DefaultClient) that follows at most two redirects, each on issuer's origin.
func originClient(base *http.Client, issuer string) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	clone := *base
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := sameOrigin(issuer, req.URL.String()); err != nil || len(via) > 2 {
			return identity.ErrUnavailable
		}
		return nil
	}
	return &clone
}

func sameOrigin(issuer, raw string) error {
	base, err := url.Parse(issuer)
	if err != nil {
		return err
	}
	target, err := url.Parse(raw)
	if err != nil || target.Host != base.Host || target.Scheme != base.Scheme {
		return errors.New("endpoint outside issuer origin")
	}
	return nil
}

func stringClaim(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return value
}

func audienceClaim(raw any) []string {
	switch value := raw.(type) {
	case string:
		if value == "" {
			return nil
		}
		return []string{value}
	case []any:
		var out []string
		for _, item := range value {
			if text, ok := item.(string); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func groupClaim(raw any) []string {
	return audienceClaim(raw)
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func numeric(raw any) (int64, bool) {
	switch value := raw.(type) {
	case float64:
		return int64(value), true
	case json.Number:
		parsed, err := value.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func randomRaw() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
