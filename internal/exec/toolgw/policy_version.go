package toolgw

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// (Policy Studio, spec §4.4; the conditions of the studio's security
// review): the first gate enforces the tenant's own signed policy version.
//
// The control plane publishes a tenant's policy as rows of policy_versions (governance
// migration 0019): a platform template named by id and digest, the tenant's overlay, and an
// ECDSA P-256 signature over the fields of internal/shared/contracts/policyversion.Signed.
// With Options.TenantPolicy set, the first gate of every call is decided by the calling
// tenant's current version (the highest number, never the latest time), and nothing a caller
// sends chooses it: the tenant is the authenticated one, and Signed is built from that tenant
// and the row's own columns only.
//
// A row is nothing until it has passed every check, in this order. The first failure refuses
// the tenant with the reason on the right and names the check in one log line:
//
//	rewound          the number is below one this process already verified for    policy_version_rewound
//	                 the tenant, or the tenant had a verified version and now
//	                 has no row
//	no_key           no policy signing key is configured                          policy_version_invalid
//	tenant           the row is not the bound tenant's                            policy_version_invalid
//	overlay_digest   the stored overlay does not hash to the row's overlay digest policy_version_invalid
//	content_digest   the row's content digest is not the one its template id,     policy_version_invalid
//	                 template digest and overlay digest determine
//	signing_key      the row names a key this gateway does not trust              policy_version_invalid
//	signed_fields    a signed column is not in its only accepted form             policy_version_invalid
//	signature        the signature does not verify over tenant, version, template policy_version_invalid
//	                 id and digest, overlay digest and publication time
//	template_id      this binary ships no template of that id                     policy_template_unavailable
//	template_digest  the template this binary ships is not the code the version   policy_template_unavailable
//	                 was approved for
//	overlay_schema   the overlay does not satisfy the shipped template's schema   policy_version_invalid
//	                 and list keys
//	evaluator        the template does not compile in the sandbox over it         policy_version_invalid
//	pre_approvals    the overlay's pre-approvals are not what the schema promises policy_version_invalid
//
// The results, and no other:
//
//   - the tenant has no version row (and never had a verified one in this process): the
//     platform default policy (Options.Policy) decides and the audit label is the gateway's
//     own, exactly as without this file;
//   - the current version passes: the template is evaluated in the sandbox
//     (policy.NewSandboxed) with the overlay as data.overlay, and the audit label names the
//     version: <template_id>-v<version>@sha256:<content digest>;
//   - anything else: the call is denied at the policy stage with one of the three reasons.
//     There is no fallback: not to the platform default, not to an earlier version, not to an
//     expired cache entry, and never to the shipped template over an overlay that was approved
//     for another template digest.
//
// A database error is none of these: the call answers 503 and nothing is cached.
//
// A result is cached per tenant for at most MaxPolicyVersionCacheTTL, counted from before the
// row was read, so a new version is enforced within that time without a restart. A refusal is
// cached as a refusal for the same time (a broken row does not cost a verification per call);
// nothing is ever cached as usable that did not pass every check. The highest verified number
// per tenant (the rewind floor) is kept for the life of the process only: a restarted gateway
// accepts whatever verified version is current.
//
// The gateway does not look at the agp.policy pack: the pack gates publishing and the studio,
// not enforcement, so a version published while the pack was on stays enforced.

const (
	// MaxPolicyVersionCacheTTL is the longest a resolved policy version is reused, and the
	// default.
	MaxPolicyVersionCacheTTL = 10 * time.Second

	// The denies of a tenant whose current policy version cannot be enforced. They are the
	// gateway's own reasons (no policy returned them), so they are recorded as they are, not
	// as policy_<reason>.
	reasonPolicyVersionInvalid      = "policy_version_invalid"
	reasonPolicyTemplateUnavailable = "policy_template_unavailable"
	reasonPolicyVersionRewound      = "policy_version_rewound"

	// UnverifiedPolicyLabel is the audit label of those denies. No policy decided them: not the
	// tenant's version (it was not verified, so it is not named) and not the platform default
	// (it was not consulted), so the row carries neither label and a query by label never
	// counts a refusal under a policy. It has the shape of every label; the digest is zeros.
	UnverifiedPolicyLabel = "policy-version-unverified@sha256:0000000000000000000000000000000000000000000000000000000000000000"

	// maxPolicyOverlayText bounds overlay::text as read. jsonb prints a space after every
	// ":" and "," so the text of a canonical overlay of MaxCanonicalBytes is under twice that;
	// it is also the table's own CHECK.
	maxPolicyOverlayText = 2 * policyversion.MaxCanonicalBytes
	// maxPolicyEvaluators bounds the prepared evaluators kept.
	maxPolicyEvaluators = 256
	// policyVersionReadTimeout bounds the read of one tenant's current version.
	policyVersionReadTimeout = 5 * time.Second
)

// Checks a policy version can fail (the "check" of the log line).
const (
	checkRewound        = "rewound"
	checkNoKey          = "no_key"
	checkTenant         = "tenant"
	checkOverlayDigest  = "overlay_digest"
	checkContentDigest  = "content_digest"
	checkSigningKey     = "signing_key"
	checkSignedFields   = "signed_fields"
	checkSignature      = "signature"
	checkTemplateID     = "template_id"
	checkTemplateDigest = "template_digest"
	checkOverlaySchema  = "overlay_schema"
	checkEvaluator      = "evaluator"
	checkPreApprovals   = "pre_approvals"
)

// Results of one resolution (toolgw_policy_version_resolutions_total{result}) beyond the three
// deny reasons, which are results under their own names.
const (
	resolutionDefault     = "platform_default"
	resolutionVersion     = "version"
	resolutionUnavailable = "unavailable"
)

// refusal is why a tenant's current version cannot be enforced: the recorded deny reason and
// the check that failed.
type refusal struct {
	reason string
	check  string
}

func refuse(check string) *refusal {
	switch check {
	case checkRewound:
		return &refusal{reason: reasonPolicyVersionRewound, check: check}
	case checkTemplateID, checkTemplateDigest:
		return &refusal{reason: reasonPolicyTemplateUnavailable, check: check}
	}
	return &refusal{reason: reasonPolicyVersionInvalid, check: check}
}

// PolicyVersionRow is one tenant's current policy_versions row as stored. Nothing in it is
// trusted until TenantPolicy has verified it. Overlay is overlay::text, nil when the stored
// text is larger than any overlay the control plane can publish.
type PolicyVersionRow struct {
	TenantID       string
	Version        int
	TemplateID     string
	TemplateDigest string
	Overlay        []byte
	OverlayDigest  string
	ContentDigest  string
	SigningKeyID   string
	Signature      string
	PublishedAt    time.Time
}

// PolicyVersionSource reads the current policy version of the tenant bound to ctx. found is
// false when the tenant has none. It never takes a tenant from the caller.
type PolicyVersionSource interface {
	CurrentPolicyVersion(ctx context.Context) (row PolicyVersionRow, found bool, err error)
}

// PostgresPolicyVersions reads policy_versions (governance migration 0019) in a read-only
// transaction bound to the tenant with tenancy.BindTx, like PostgresCapabilities: forced RLS
// is the isolation boundary, and the statement names the bound tenant as well. internal/exec
// may not import internal/modules, so the gateway reads the studio's table directly; the
// checks of TenantPolicy, not the read, are what make a row count. It reads this one table
// and writes nothing. Every text column is cut to just over its longest valid form: a longer
// value fails verification instead of being carried around.
type PostgresPolicyVersions struct {
	DB *sql.DB
}

const policyVersionQuery = `SELECT tenant_id::text, version, left(template_id, 65), left(template_digest, 72),
	CASE WHEN octet_length(overlay::text) <= $2 THEN overlay::text END,
	left(overlay_digest, 72), left(content_digest, 72), left(signing_key_id, 65), left(signature, 129), published_at
	FROM policy_versions WHERE tenant_id = $1::uuid ORDER BY version DESC LIMIT 1`

func (p PostgresPolicyVersions) CurrentPolicyVersion(ctx context.Context) (PolicyVersionRow, bool, error) {
	if p.DB == nil {
		return PolicyVersionRow{}, false, ErrDependency
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return PolicyVersionRow{}, false, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PolicyVersionRow{}, false, ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return PolicyVersionRow{}, false, ErrDependency
	}
	var (
		row     PolicyVersionRow
		version int64
		overlay sql.NullString
	)
	err = tx.QueryRowContext(ctx, policyVersionQuery, scope.TenantID, maxPolicyOverlayText).Scan(&row.TenantID, &version, &row.TemplateID,
		&row.TemplateDigest, &overlay, &row.OverlayDigest, &row.ContentDigest, &row.SigningKeyID, &row.Signature, &row.PublishedAt)
	found := !errors.Is(err, sql.ErrNoRows)
	if err != nil && found {
		return PolicyVersionRow{}, false, ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return PolicyVersionRow{}, false, ErrDependency
	}
	if !found {
		return PolicyVersionRow{}, false, nil
	}
	// A number outside the contract's range stays out of range (0 is never a version).
	if version >= 1 && version <= policyversion.MaxVersion {
		row.Version = int(version)
	}
	if overlay.Valid {
		row.Overlay = []byte(overlay.String)
	}
	return row, true, nil
}

// TenantPolicyOptions configures a TenantPolicy. Source is required.
type TenantPolicyOptions struct {
	// Verifier holds the trusted policy signing keys (TOOLGW_POLICY_PUBLIC_KEY_FILE). nil
	// means no key is configured: a tenant that has a version row is refused
	// (policy_version_invalid, check no_key), because its version cannot be verified; a tenant
	// with no row keeps the platform default.
	Verifier *policyversion.Verifier
	Source   PolicyVersionSource
	// CacheTTL is how long a resolved version is reused: zero is MaxPolicyVersionCacheTTL;
	// anything negative or longer is refused.
	CacheTTL time.Duration
	// Now is the clock of the cache (tests); nil is time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// Registerer receives toolgw_policy_version_resolutions_total; nil registers nothing.
	Registerer prometheus.Registerer
}

// TenantPolicy resolves, verifies and caches the policy version that decides the first gate
// for a tenant. It is safe for concurrent use.
type TenantPolicy struct {
	verifier    *policyversion.Verifier
	source      PolicyVersionSource
	ttl         time.Duration
	now         func() time.Time
	logger      *slog.Logger
	resolutions *prometheus.CounterVec

	mu        sync.Mutex
	tenants   map[string]*tenantPolicyState
	lastSweep time.Time

	evalMu     sync.Mutex
	evaluators map[evaluatorKey]*cachedEvaluator
	evalTick   uint64
}

// NewTenantPolicy validates the options.
func NewTenantPolicy(opts TenantPolicyOptions) (*TenantPolicy, error) {
	if opts.Source == nil {
		return nil, errors.New("toolgw: tenant policy needs a version source")
	}
	if opts.Verifier != nil && len(opts.Verifier.KeyIDs()) == 0 {
		return nil, errors.New("toolgw: tenant policy verifier trusts no key")
	}
	if opts.CacheTTL < 0 || opts.CacheTTL > MaxPolicyVersionCacheTTL {
		return nil, errors.New("toolgw: the policy version cache time is at most 10s")
	}
	p := &TenantPolicy{verifier: opts.Verifier, source: opts.Source, ttl: opts.CacheTTL, now: opts.Now, logger: opts.Logger,
		tenants: map[string]*tenantPolicyState{}, evaluators: map[evaluatorKey]*cachedEvaluator{}}
	if p.ttl == 0 {
		p.ttl = MaxPolicyVersionCacheTTL
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.logger == nil {
		p.logger = slog.Default()
	}
	if opts.Registerer != nil {
		p.resolutions = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_policy_version_resolutions_total",
			Help: "Reads of a tenant's current policy version by result: platform_default, version, the deny reasons policy_version_invalid, " +
				"policy_template_unavailable and policy_version_rewound, or unavailable. Cached results are not counted."},
			[]string{"result"})
		if err := opts.Registerer.Register(p.resolutions); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// tenantVersion is one verified policy version. It is immutable once built.
type tenantVersion struct {
	number     int
	templateID string
	// label is the audit label: <template_id>-v<version>@sha256:<content digest>.
	label string
	eval  *policy.Evaluator
	// preApprovals are the overlay's capped pre-approvals by authenticated agent and
	// capability (preapproval.go). The policy never reads them.
	preApprovals map[preApprovalKey]int
}

// policyResolution is what decides a tenant's first gate: a verified version, a refusal, or
// (both nil) the platform default.
type policyResolution struct {
	version *tenantVersion
	refused *refusal
}

// tenantPolicyState is one tenant's cache entry and its rewind floor. Everything but gate is
// guarded by gate, which holds one token: resolutions of one tenant are serialised, so a
// burst at expiry reads and verifies once.
type tenantPolicyState struct {
	gate chan struct{}
	// floor is the highest version number this process verified for the tenant. It only
	// grows and is never dropped.
	floor    int
	resolved policyResolution
	loadedAt time.Time
	cached   bool
}

func (p *TenantPolicy) fresh(st *tenantPolicyState, now time.Time) bool {
	// A clock that went back makes the entry stale, never younger.
	return st.cached && !now.Before(st.loadedAt) && now.Sub(st.loadedAt) < p.ttl
}

// state returns the tenant's entry, creating it. Once per cache time it also releases the
// resolved versions of tenants that stopped calling, so an idle tenant pins no evaluator; the
// floor of every tenant is kept.
func (p *TenantPolicy) state(tenantID string, now time.Time) *tenantPolicyState {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.lastSweep) || now.Sub(p.lastSweep) >= p.ttl {
		p.lastSweep = now
		for _, st := range p.tenants {
			select {
			case st.gate <- struct{}{}:
				if st.cached && !p.fresh(st, now) {
					st.resolved, st.cached = policyResolution{}, false
				}
				<-st.gate
			default: // being resolved right now
			}
		}
	}
	st, ok := p.tenants[tenantID]
	if !ok {
		st = &tenantPolicyState{gate: make(chan struct{}, 1)}
		p.tenants[tenantID] = st
	}
	return st
}

// resolve returns what decides the first gate for the tenant bound to ctx. An error is a
// dependency failure (503): nothing was decided and nothing is cached.
func (p *TenantPolicy) resolve(ctx context.Context) (policyResolution, error) {
	scope, ok := tenancy.FromContext(ctx)
	if p == nil || !ok {
		return policyResolution{}, ErrDependency
	}
	st := p.state(scope.TenantID, p.now())
	select {
	case st.gate <- struct{}{}:
	case <-ctx.Done():
		return policyResolution{}, ErrDependency
	}
	defer func() { <-st.gate }()
	if ctx.Err() != nil {
		return policyResolution{}, ErrDependency
	}
	// The age of an entry is counted from before its row was read.
	started := p.now()
	if p.fresh(st, started) {
		return st.resolved, nil
	}
	// An expired entry is gone before the read: a failed read leaves nothing to fall back to.
	st.resolved, st.cached = policyResolution{}, false
	readCtx, cancel := context.WithTimeout(ctx, policyVersionReadTimeout)
	row, found, err := p.source.CurrentPolicyVersion(readCtx)
	cancel()
	if err != nil {
		p.count(resolutionUnavailable)
		return policyResolution{}, ErrDependency
	}
	var resolved policyResolution
	switch {
	case !found && st.floor == 0:
		p.count(resolutionDefault)
	case !found:
		// The tenant had a verified version and the table now has none: a rewound table,
		// never the platform default.
		resolved.refused = refuse(checkRewound)
		p.refused(ctx, PolicyVersionRow{}, st.floor, resolved.refused)
	default:
		if resolved.version, resolved.refused = p.verify(scope.TenantID, row, st); resolved.refused != nil {
			resolved.version = nil
			p.refused(ctx, row, st.floor, resolved.refused)
			break
		}
		p.count(resolutionVersion)
	}
	st.resolved, st.loadedAt, st.cached = resolved, started, true
	return resolved, nil
}

func (p *TenantPolicy) count(result string) {
	if p.resolutions != nil {
		p.resolutions.WithLabelValues(result).Inc()
	}
}

// refused counts and logs one version that cannot be enforced, under a fixed message per
// reason (toolgw.policy_version_invalid, toolgw.policy_template_unavailable,
// toolgw.policy_version_rewound): the template id (only when it has the form of one), the
// version number the database holds, the check that failed and, for a rewind, the highest
// number this process verified. Never the tenant, the overlay, a digest, the key id or the
// signature.
func (p *TenantPolicy) refused(ctx context.Context, row PolicyVersionRow, floor int, why *refusal) {
	p.count(why.reason)
	templateID := ""
	if policyversion.ValidTemplateID(row.TemplateID) {
		templateID = row.TemplateID
	}
	attrs := []any{"template_id", templateID, "version", row.Version, "check", why.check}
	if why.reason == reasonPolicyVersionRewound {
		attrs = append(attrs, "verified_version", floor)
	}
	p.logger.ErrorContext(ctx, "toolgw."+why.reason, attrs...)
}

// authenticate proves that row is a version the policy signer published for tenantID with
// exactly this overlay: the row is the tenant's, the stored overlay hashes to the row's
// overlay digest, the row's content digest is the one its fields determine, and the signature
// verifies over the signed fields. Signed is built from tenantID (the request's verified
// tenant) and the row's columns, never from the row's own tenant column. It returns the
// overlay without insignificant white space and "" on success, or the check that failed. It
// does not look at the rewind floor or at the templates this binary ships.
func (p *TenantPolicy) authenticate(tenantID string, row PolicyVersionRow) (overlay []byte, check string) {
	if p.verifier == nil {
		return nil, checkNoKey
	}
	if row.TenantID != tenantID {
		return nil, checkTenant
	}
	// jsonb keeps neither key order nor spacing, so the text is never hashed as read: its
	// white space is removed (the canonical form takes at most MaxCanonicalBytes, and jsonb's
	// own text of a valid overlay can be longer) and OverlayDigest canonicalises and hashes it.
	if len(row.Overlay) == 0 || len(row.Overlay) > maxPolicyOverlayText {
		return nil, checkOverlayDigest
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, row.Overlay); err != nil {
		return nil, checkOverlayDigest
	}
	if digest, err := policyversion.OverlayDigest(compact.Bytes()); err != nil || digest != row.OverlayDigest {
		return nil, checkOverlayDigest
	}
	// The content digest is not signed: it is a function of three fields that are.
	if digest, err := policyversion.ContentDigest(row.TemplateID, row.TemplateDigest, row.OverlayDigest); err != nil || digest != row.ContentDigest {
		return nil, checkContentDigest
	}
	signed := policyversion.Signed{TenantID: tenantID, Version: row.Version, TemplateID: row.TemplateID, TemplateDigest: row.TemplateDigest,
		OverlayDigest: row.OverlayDigest, PublishedAt: row.PublishedAt}
	err := p.verifier.Verify(signed, row.SigningKeyID, row.Signature)
	switch {
	case err == nil:
		return compact.Bytes(), ""
	case errors.Is(err, policyversion.ErrUnknownKey):
		return nil, checkSigningKey
	case errors.Is(err, policyversion.ErrBadSignature):
		return nil, checkSignature
	}
	return nil, checkSignedFields
}

// verify runs every check on the tenant's current row in the documented order and builds the
// usable version, or returns why it cannot be enforced. The caller holds st.gate.
func (p *TenantPolicy) verify(tenantID string, row PolicyVersionRow, st *tenantPolicyState) (*tenantVersion, *refusal) {
	// A current number below one already verified is a rewound table whatever else the row
	// is: an incident of its own, reported before anything about the row itself.
	if row.Version < st.floor {
		return nil, refuse(checkRewound)
	}
	overlay, check := p.authenticate(tenantID, row)
	if check != "" {
		return nil, refuse(check)
	}
	// The signer did publish this number for this tenant: never go below it again, whatever
	// the checks that follow say about this binary's templates.
	st.floor = row.Version
	tpl, err := policytemplates.Get(row.TemplateID)
	if err != nil {
		return nil, refuse(checkTemplateID)
	}
	if tpl.Digest != row.TemplateDigest {
		// The overlay was approved for other code than this binary ships. It is never
		// evaluated against the shipped template.
		return nil, refuse(checkTemplateDigest)
	}
	canonical, _, err := tpl.Validate(overlay)
	if err != nil {
		return nil, refuse(checkOverlaySchema)
	}
	eval, err := p.evaluator(tpl, row.OverlayDigest, row.ContentDigest, canonical)
	if err != nil {
		return nil, refuse(checkEvaluator)
	}
	preApprovals, err := parsePreApprovals(canonical)
	if err != nil {
		return nil, refuse(checkPreApprovals)
	}
	return &tenantVersion{number: row.Version, templateID: tpl.ID, label: tpl.ID + "-v" + strconv.Itoa(row.Version) + "@" + row.ContentDigest,
		eval: eval, preApprovals: preApprovals}, nil
}

// evaluatorKey identifies a prepared evaluator by what it evaluates: the template's code and
// the overlay. Never by a signature (ECDSA signatures are malleable) and never by a tenant or
// a version number, so tenants and versions with the same content share one.
type evaluatorKey struct {
	templateID     string
	templateDigest string
	overlayDigest  string
}

type cachedEvaluator struct {
	eval *policy.Evaluator
	used uint64
}

// evaluator returns the prepared sandboxed evaluator of a verified template and overlay. At
// most maxPolicyEvaluators are kept; the least recently used one goes first.
func (p *TenantPolicy) evaluator(tpl policytemplates.Template, overlayDigest, contentDigest string, canonical []byte) (*policy.Evaluator, error) {
	key := evaluatorKey{templateID: tpl.ID, templateDigest: tpl.Digest, overlayDigest: overlayDigest}
	p.evalMu.Lock()
	p.evalTick++
	if hit, ok := p.evaluators[key]; ok {
		hit.used = p.evalTick
		p.evalMu.Unlock()
		return hit.eval, nil
	}
	p.evalMu.Unlock()

	var document map[string]any
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	if err := dec.Decode(&document); err != nil {
		return nil, err
	}
	// The evaluator's own bundle is not the audit label: the label names the version number,
	// which tenants and versions sharing this evaluator do not share.
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Bundle: policy.Bundle{Version: tpl.ID, Digest: contentDigest}, Query: tpl.Entrypoint,
		Modules: tpl.Modules(), Data: map[string]any{policytemplates.DataKey: document}})
	if err != nil {
		return nil, err
	}

	p.evalMu.Lock()
	defer p.evalMu.Unlock()
	if hit, ok := p.evaluators[key]; ok { // compiled twice at once: keep the first
		return hit.eval, nil
	}
	if len(p.evaluators) >= maxPolicyEvaluators {
		var oldest evaluatorKey
		least, first := uint64(0), true
		for candidate, entry := range p.evaluators {
			if first || entry.used < least {
				oldest, least, first = candidate, entry.used, false
			}
		}
		delete(p.evaluators, oldest)
	}
	p.evalTick++
	p.evaluators[key] = &cachedEvaluator{eval: eval, used: p.evalTick}
	return eval, nil
}

// tenantPolicyCall is what the first gate leaves for the risk gate of the same call: the
// verified version that decided (nil when the platform default did) and the authenticated
// agent ("" when the caller is not an agent).
type tenantPolicyCall struct {
	version *tenantVersion
	agentID string
}

type tenantPolicyCallKey struct{}

func tenantPolicyCallFrom(ctx context.Context) *tenantPolicyCall {
	call, _ := ctx.Value(tenantPolicyCallKey{}).(*tenantPolicyCall)
	return call
}

// authorizeTenant is the first gate. It returns the decision, the audit label of the policy
// that decided and, for a call a tenant's version decided, a context that carries that version
// to the risk gate. The error is nil (allow), a *DeniedError (the policy denied, or the
// tenant's current version cannot be enforced) or ErrDependency (the version could not be
// read: 503, nothing recorded) or a *SteeredError (the policy steered: 412, steer.go). Without
// Options.TenantPolicy it is authorize over the platform default and policy_versions is never
// read.
func (g *Gateway) authorizeTenant(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, trusted *policy.TrustedContext, capability Capability) (context.Context, policy.Decision, string, error) {
	// the agent's history, from the decision log, for whichever policy decides.
	history, err := g.agentHistory(ctx, trusted, envelope)
	if err != nil {
		return ctx, policy.Decision{}, g.bundleName, ErrDependency
	}
	if g.tenantPolicy == nil {
		decision, err := authorize(ctx, g.policy, g.caps, envelope, trusted, capability, history, g.steerGate(ctx))
		return ctx, decision, g.bundleName, err
	}
	// The tenant of the version is the authenticated one, which invoke bound to ctx.
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != trusted.TenantID {
		return ctx, policy.Decision{}, g.bundleName, ErrDependency
	}
	resolved, err := g.tenantPolicy.resolve(ctx)
	if err != nil {
		return ctx, policy.Decision{}, g.bundleName, ErrDependency
	}
	if resolved.refused != nil {
		// No version was verified and enforced, so none is named, and the platform default
		// did not decide either: the row carries the fixed label of a refusal.
		return ctx, policy.Decision{Outcome: "deny"}, UnverifiedPolicyLabel, deny(resolved.refused.reason)
	}
	if resolved.version == nil {
		decision, err := authorize(ctx, g.policy, g.caps, envelope, trusted, capability, history, g.steerGate(ctx))
		return ctx, decision, g.bundleName, err
	}
	call := &tenantPolicyCall{version: resolved.version}
	if trusted.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		call.agentID = trusted.PrincipalID
	}
	ctx = context.WithValue(ctx, tenantPolicyCallKey{}, call)
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("toolgw.policy_version", resolved.version.number))
	decision, err := authorize(ctx, resolved.version.eval, g.caps, envelope, trusted, capability, history, g.steerGate(ctx))
	return ctx, decision, resolved.version.label, err
}

// steerGate is the delegation gate a steer target must also pass: the one runP4 runs, and only
// when it runs (agp.identity on for the tenant); nil otherwise.
func (g *Gateway) steerGate(ctx context.Context) DelegationChecker {
	if g.identity == nil || !g.identity(ctx) {
		return nil
	}
	return currentP4().delegation
}
