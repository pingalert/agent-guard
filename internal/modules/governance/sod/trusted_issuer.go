package sod

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/lib/pq"
)

// trusted_issuer: a tenant admin proposes a per-tenant trusted issuer and a
// change-approver approves it. The payload is one of two closed shapes:
//
//	{action: put, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects[, base_revision]}
//	{action: remove, name[, base_revision]}
//
// base_revision is the revision of the registration the change was written against, 0 when the name must not be
// registered. When it is given, filing and approving are refused unless it is still the current revision, and the
// write itself names it and needs the registration to be no newer than the request, so an approved change never
// replaces or removes a registration made or replaced after it was filed. Without it a change applies to whatever is
// registered when it executes.
//
// put creates the tenant's registration of that name or replaces it whole; remove deletes it.
// agent_claim is sub only: a shared multi-tenant issuer (GitHub Actions OIDC) lets the caller
// shape other claims. An audience starting tool-gw: must be the filing tenant's own
// tool-gw:<tenant id> (400 otherwise). A jwks_uri whose host is an IP literal or localhost is
// refused (the gateway's fetch never reaches one). Filing and approving are refused (412
// trusted_issuer_not_applicable) while the change could not apply: a subject maps to an agent that
// is not a live agent of the tenant, the (issuer, audience) pair is registered other than as this
// tenant's registration of this name, a put would be the tenant's eleventh registration, or a
// remove names no registration. Those checks are advisory: execution writes trusted_issuers
// (governance 0041), whose unique index and guard decide, and a change they refuse is recorded
// failed (trustedIssuerInapplicable).

// Trusted issuer payload actions.
const (
	TrustedIssuerPut    = "put"
	TrustedIssuerRemove = "remove"
)

// Bounds of a trusted_issuer payload (governance 0041 enforces the same).
const (
	MaxTrustedIssuers        = 10
	MaxTrustedIssuerSubjects = 32
	maxSubjectValueBytes     = 256
)

// ReservedAudiencePrefix starts the audience the operator page advises, tool-gw:<tenant id>; only the
// filing tenant's own value may use it (governance 0041 checks the same).
const ReservedAudiencePrefix = "tool-gw:"

var (
	issuerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// credentialShape refuses a pasted credential (a key, a bearer, a JWT) as an audience or claim value.
	credentialShape = regexp.MustCompile(`(?i)(-----BEGIN|bearer\s|ghp_|gho_|github_pat_|sk[_-]live|AKIA[0-9A-Z]{8}|xox[baprs]-|eyJ[A-Za-z0-9_-]{10,}\.)`)
)

// trustedIssuerSpec picks the payload shape by its action.
func trustedIssuerSpec(p map[string]any) (fieldSpec, func(map[string]any) string) {
	subject := func(v map[string]any) string { return "trusted-issuer:" + v["name"].(string) }
	spec := fieldSpec{"action": "enum:" + TrustedIssuerPut, "name": "issuer_name", "issuer": "issuer_url", "audience": "audience",
		"jwks_uri": "jwks_url", "agent_claim": "enum:sub", "max_lifetime_seconds": "lifetime", "subjects": "subjects"}
	if action, _ := p["action"].(string); action == TrustedIssuerRemove {
		spec = fieldSpec{"action": "enum:" + TrustedIssuerRemove, "name": "issuer_name"}
	}
	if _, named := p["base_revision"]; named {
		spec["base_revision"] = "count"
	}
	return spec, subject
}

// trustedIssuerBase is the base_revision a trusted_issuer payload names, nil when it names none. A stored value
// that does not read back is -1, which no registration has, so the change never applies.
func trustedIssuerBase(payload map[string]any) *int {
	raw, named := payload["base_revision"]
	if !named {
		return nil
	}
	base, ok := wholeNumber(raw)
	if !ok {
		base = -1
	}
	return &base
}

// trustedIssuerField validates one trusted_issuer field kind; handled is false for any other kind.
func trustedIssuerField(kind string, raw any) (value any, ok, handled bool) {
	switch kind {
	case "issuer_name":
		v, isString := raw.(string)
		return v, isString && issuerName.MatchString(v), true
	case "issuer_url":
		v, isString := raw.(string)
		return v, isString && wim.ValidIssuerURL(v, 512), true
	case "jwks_url":
		v, isString := raw.(string)
		return v, isString && wim.ValidIssuerURL(v, 2048) && publicHost(v), true
	case "audience":
		v, isString := raw.(string)
		return v, isString && printable(v, 256) && !credentialShape.MatchString(v), true
	case "lifetime":
		n, isNumber := wholeNumber(raw)
		return n, isNumber && n >= int(wim.MinFederatedLifetime/time.Second) && n <= int(wim.MaxFederatedLifetime/time.Second), true
	case "subjects":
		m, isMap := raw.(map[string]any)
		if !isMap || len(m) == 0 || len(m) > MaxTrustedIssuerSubjects {
			return nil, false, true
		}
		out := map[string]any{}
		for key, agent := range m {
			id, isString := agent.(string)
			if !subjectValue(key) || !isString || !types.Valid(types.AgentID(id)) || credentialShape.MatchString(key) {
				return nil, false, true
			}
			out[key] = id
		}
		return out, true, true
	}
	return nil, false, false
}

// publicHost refuses a URL whose host is an IP literal or localhost: the gateway's guarded fetch
// would always refuse it.
func publicHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host != "" && net.ParseIP(host) == nil && host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

// trustedIssuerAudienceOwn reports whether a put's audience is outside the reserved prefix or is the
// filing tenant's own reserved audience (Create; a remove carries no audience).
func trustedIssuerAudienceOwn(tenantID string, payload map[string]any) bool {
	audience, _ := payload["audience"].(string)
	return !strings.HasPrefix(audience, ReservedAudiencePrefix) || audience == ReservedAudiencePrefix+tenantID
}

// printable is 1..max bytes of printable ASCII without spaces.
func printable(v string, max int) bool {
	if v == "" || len(v) > max {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// subjectValue is an agent claim value: 1..256 bytes of valid UTF-8 with no control or format character.
func subjectValue(v string) bool {
	if v == "" || len(v) > maxSubjectValueBytes || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// trustedIssuerOpen reports whether an approved trusted_issuer change could apply now, in the caller's
// tenant-bound transaction: ErrTrustedIssuerNotApplicable when it could not. Every statement names the
// tenant besides RLS; the pair function reads the tenant from the transaction's app.tenant_id.
func trustedIssuerOpen(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) error {
	name, _ := payload["name"].(string)
	var revision int // 0: the tenant has no registration of that name
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(revision), 0) FROM trusted_issuers WHERE tenant_id = $1::uuid AND name = $2`,
		tenantID, name).Scan(&revision); err != nil {
		return ErrUnavailable
	}
	if base := trustedIssuerBase(payload); base != nil && *base != revision {
		return ErrTrustedIssuerNotApplicable
	}
	exists := revision > 0
	if payload["action"] == TrustedIssuerRemove {
		if exists {
			return nil
		}
		return ErrTrustedIssuerNotApplicable
	}
	if !exists {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM trusted_issuers WHERE tenant_id = $1::uuid`, tenantID).Scan(&count); err != nil {
			return ErrUnavailable
		}
		if count >= MaxTrustedIssuers {
			return ErrTrustedIssuerNotApplicable
		}
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT agp_trusted_issuer_pair_taken($1, $2, $3)`,
		name, payload["issuer"], payload["audience"]).Scan(&taken); err != nil {
		return ErrUnavailable
	}
	if taken {
		return ErrTrustedIssuerNotApplicable
	}
	subjects, _ := payload["subjects"].(map[string]any)
	agents := map[string]bool{}
	for _, agent := range subjects {
		id, _ := agent.(string)
		agents[id] = true
	}
	ids := make([]string, 0, len(agents))
	for id := range agents {
		ids = append(ids, id)
	}
	raw, _ := json.Marshal(ids)
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE id::text IN (SELECT jsonb_array_elements_text($1::jsonb))
		AND deleted_at IS NULL AND tenant_id = $2::uuid`, string(raw), tenantID).Scan(&live); err != nil {
		return ErrUnavailable
	}
	if live != len(ids) {
		return ErrTrustedIssuerNotApplicable
	}
	return nil
}

// trustedIssuerSame refuses the approval of a change whose base_revision above 0 is the revision of a registration made
// after the change was filed: a name removed and registered again starts at revision 1 again (governance 0041), so the
// revision alone does not say which registration the change was written against. created_at is kept by a replacement.
func trustedIssuerSame(ctx context.Context, tx *sql.Tx, r ChangeRequest) error {
	base := trustedIssuerBase(r.Payload)
	if base == nil || *base == 0 {
		return nil
	}
	name, _ := r.Payload["name"].(string)
	var later bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM trusted_issuers WHERE tenant_id = $1::uuid AND name = $2 AND created_at > $3::timestamptz)`,
		r.TenantID, name, r.CreatedAt).Scan(&later); err != nil {
		return ErrUnavailable
	}
	if later {
		return ErrTrustedIssuerNotApplicable
	}
	return nil
}

// applyTrustedIssuer executes an approved trusted_issuer change under the tenant's
// trusted-issuer lock. Governance 0041's guard re-checks the request, so no other path writes a
// registration. The caller holds a savepoint: a refusal trustedIssuerInapplicable names is rolled
// back to it and recorded failed. A change that names a base_revision writes only over that revision (0: only a new
// row), whatever was checked when it was filed and approved.
func applyTrustedIssuer(ctx context.Context, tx *sql.Tx, r ChangeRequest, now time.Time, ids func() (string, error)) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('trusted-issuers:' || $1, 0))`, r.TenantID); err != nil {
		return err
	}
	name, _ := r.Payload["name"].(string)
	base := trustedIssuerBase(r.Payload)
	if r.Payload["action"] == TrustedIssuerRemove {
		// A DELETE has no new row: the guard reads the change request from this transaction's setting.
		if _, err := tx.ExecContext(ctx, `SELECT set_config('agp.trusted_issuer_change', $1, true)`, r.ID); err != nil {
			return err
		}
		return exactlyOne(tx.ExecContext(ctx, `DELETE FROM trusted_issuers WHERE tenant_id = $1::uuid AND name = $2
			AND ($3::int IS NULL OR revision = $3::int AND created_at <= $4::timestamptz)`, r.TenantID, name, base, r.CreatedAt))
	}
	subjects, err := json.Marshal(r.Payload["subjects"])
	if err != nil {
		return err
	}
	lifetime, ok := wholeNumber(r.Payload["max_lifetime_seconds"])
	if !ok {
		return ErrInvalid
	}
	res, err := tx.ExecContext(ctx, `UPDATE trusted_issuers SET issuer = $2, audience = $3, jwks_uri = $4, agent_claim = $5,
		max_lifetime_seconds = $6, subjects = $7::jsonb, revision = revision + 1, change_request_id = $8, updated_at = $9
		WHERE tenant_id = $10::uuid AND name = $1 AND ($11::int IS NULL OR revision = $11::int AND created_at <= $12::timestamptz)`,
		name, r.Payload["issuer"], r.Payload["audience"], r.Payload["jwks_uri"], r.Payload["agent_claim"], lifetime, string(subjects), r.ID, now,
		r.TenantID, base, r.CreatedAt)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	if base != nil && *base != 0 {
		return ErrPrecondition // the revision it replaces is gone: never write a new row instead
	}
	id, err := ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return errors.Join(ErrUnavailable, err)
	}
	return exactlyOne(tx.ExecContext(ctx, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim,
		max_lifetime_seconds, subjects, revision, change_request_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, 1, $10, $11, $11)`,
		id, r.TenantID, name, r.Payload["issuer"], r.Payload["audience"], r.Payload["jwks_uri"], r.Payload["agent_claim"], lifetime,
		string(subjects), r.ID, now))
}

// trustedIssuerInapplicable reports whether applyTrustedIssuer's error is governance 0041 refusing an
// approved change that can no longer apply: a unique violation (another tenant executed the
// pair first), a check violation (an agent deleted since approval, an eleventh registration, a
// reserved audience), the guard's refusal, or a removed row that is gone. 40001 (the guard's revision
// check, also Postgres's serialization failure) and every other error stay retryable.
func trustedIssuerInapplicable(err error) bool {
	if errors.Is(err, ErrPrecondition) {
		return true
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505", "23514", "42501":
			return true
		}
	}
	return false
}

// trustedIssuerApplyCause names the class of a refused trusted_issuer write for the sod.trusted_issuer_apply_refused log
// line, which carries no id or payload. not_current: no row matched (the registration is gone, or is not the one
// base_revision names).
func trustedIssuerApplyCause(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return "duplicate"
		case "42501":
			return "guard"
		}
		return "constraint"
	}
	return "not_current"
}
