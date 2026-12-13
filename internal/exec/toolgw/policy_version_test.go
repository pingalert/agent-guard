package toolgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

// unit tests: the load, verify and cache path of a tenant's policy version
// (policy_version.go) on an in-memory source, and the first gate through the gateway on the
// in-memory recorder. The PostgreSQL half is policy_version_integration_test.go.

// ---- fixtures shared with the integration tests -----------------------------------------

const policyTemplate = "tool-access"

// policySigning is a policy signing key made for one test and the verifier that trusts it.
type policySigning struct {
	signer   *policyversion.Signer
	verifier *policyversion.Verifier
}

func newPolicySigning(t testing.TB) policySigning {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policyversion.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	return policySigning{signer: signer, verifier: verifier}
}

// publishedRow is the row the studio's publisher writes for one tenant, number and overlay
// (policystudio.Publisher.PublishOverlay, which internal/exec may not import): the shipped
// template's id and digest, the overlay in the canonical form Template.Validate returns, the
// overlay and content digests of the contract package, a publication time in microseconds and
// the signature of policyversion.Signer over those fields.
func publishedRow(t testing.TB, signer *policyversion.Signer, tenant string, number int, overlay string) PolicyVersionRow {
	t.Helper()
	tpl, err := policytemplates.Get(policyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	canonical, violations, err := tpl.Validate([]byte(overlay))
	if err != nil {
		t.Fatalf("overlay refused by the template: %v %v", err, violations)
	}
	row := PolicyVersionRow{TenantID: tenant, Version: number, TemplateID: tpl.ID, TemplateDigest: tpl.Digest, Overlay: canonical,
		PublishedAt: time.Date(2026, 10, 11, 9, 30, 0, 123456000, time.UTC).Add(time.Duration(number) * time.Minute)}
	return signRow(t, signer, tenant, row)
}

// signRow recomputes the digests of row from its overlay and signs it for tenant, as the
// publisher would for content the template does not vouch for (a test builds rows the real
// publisher refuses to write: another template digest, an overlay outside the schema).
func signRow(t testing.TB, signer *policyversion.Signer, tenant string, row PolicyVersionRow) PolicyVersionRow {
	t.Helper()
	var err error
	if row.OverlayDigest, err = policyversion.OverlayDigest(row.Overlay); err != nil {
		t.Fatal(err)
	}
	if row.ContentDigest, err = policyversion.ContentDigest(row.TemplateID, row.TemplateDigest, row.OverlayDigest); err != nil {
		t.Fatal(err)
	}
	row.SigningKeyID = signer.KeyID()
	if row.Signature, err = signer.Sign(policyversion.Signed{TenantID: tenant, Version: row.Version, TemplateID: row.TemplateID,
		TemplateDigest: row.TemplateDigest, OverlayDigest: row.OverlayDigest, PublishedAt: row.PublishedAt}); err != nil {
		t.Fatal(err)
	}
	return row
}

// overlayOf is a tool-access overlay: capability rules for agents and users up to medium risk,
// and capped pre-approvals given as "agent/capability/max".
func overlayOf(capabilities []string, preApprovals ...string) string {
	doc := map[string]any{"capabilities": []any{}}
	rules := []any{}
	for _, name := range capabilities {
		rules = append(rules, map[string]any{"capability": name, "principal_types": []string{"agent", "user"}, "max_risk": "medium"})
	}
	doc["capabilities"] = rules
	if len(preApprovals) > 0 {
		entries := []any{}
		for _, spec := range preApprovals {
			parts := strings.Split(spec, "/")
			var limit int
			_, _ = fmt.Sscanf(parts[2], "%d", &limit)
			entries = append(entries, map[string]any{"agent_id": parts[0], "capability": parts[1], "max_per_day": limit})
		}
		doc["pre_approvals"] = entries
	}
	raw, _ := json.Marshal(doc)
	return string(raw)
}

// largeOverlay is a valid overlay whose canonical form is just under the 64 KiB bound: 200
// rules (the schema's most) with long names and every environment.
func largeOverlay() string {
	name := func(i int) string { return fmt.Sprintf("tool.n%03d.%s", i, strings.Repeat("x", 118)) } // 128 characters, the most
	rules, denied := make([]any, 0, 200), make([]string, 0, 31)
	for i := 0; i < 200; i++ {
		rules = append(rules, map[string]any{"capability": name(i), "principal_types": []string{"agent", "user"},
			"max_risk": "medium", "environments": []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}})
	}
	for i := 0; i < 31; i++ {
		denied = append(denied, name(500+i))
	}
	raw, _ := json.Marshal(map[string]any{"capabilities": rules, "deny_capabilities": denied})
	return string(raw)
}

// assertAuditSafe requires that the P0 audit secret scanner accepts every value unchanged.
func assertAuditSafe(t testing.TB, values map[string]any) {
	t.Helper()
	if err := audit.ScanSecrets(values); err != nil {
		t.Fatalf("a fixed string trips the audit secret scanner: %v", err)
	}
	clean, err := audit.Redact(values)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range clean.(map[string]any) {
		if value != values[key] {
			t.Fatalf("%s redacted to %v", key, value)
		}
	}
}

// memVersions is an in-memory PolicyVersionSource: one current row per tenant.
type memVersions struct {
	mu    sync.Mutex
	rows  map[string]PolicyVersionRow
	err   error
	reads int
}

func (m *memVersions) CurrentPolicyVersion(ctx context.Context) (PolicyVersionRow, bool, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return PolicyVersionRow{}, false, tenancy.ErrTenantContextRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	if m.err != nil {
		return PolicyVersionRow{}, false, m.err
	}
	row, found := m.rows[scope.TenantID]
	return row, found, nil
}

func (m *memVersions) set(tenant string, row PolicyVersionRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]PolicyVersionRow{}
	}
	m.rows[tenant] = row
}

func (m *memVersions) remove(tenant string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, tenant)
}

func (m *memVersions) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *memVersions) readCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reads
}

// stepClock is a clock a test moves.
type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func newStepClock() *stepClock {
	return &stepClock{now: time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)}
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *stepClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
}

// versionRig is a TenantPolicy over an in-memory source with a clock and captured logs.
type versionRig struct {
	keys     policySigning
	source   *memVersions
	clock    *stepClock
	logs     *bytes.Buffer
	registry *prometheus.Registry
	policy   *TenantPolicy
}

func newVersionRig(t testing.TB) *versionRig {
	t.Helper()
	r := &versionRig{keys: newPolicySigning(t), source: &memVersions{}, clock: newStepClock(), logs: &bytes.Buffer{}, registry: prometheus.NewRegistry()}
	var err error
	r.policy, err = NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier, Source: r.source, Now: r.clock.Now,
		Logger: slog.New(slog.NewJSONHandler(r.logs, nil)), Registerer: r.registry})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func boundTo(t testing.TB, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// resolved is one resolution after the cache was made to expire.
func (r *versionRig) resolved(t testing.TB, tenant string) policyResolution {
	t.Helper()
	r.clock.advance(MaxPolicyVersionCacheTTL)
	got, err := r.policy.resolve(boundTo(t, tenant))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	return got
}

// count is toolgw_policy_version_resolutions_total{result} as the registry exposes it.
func (r *versionRig) count(result string) float64 {
	families, err := r.registry.Gather()
	if err != nil {
		return -1
	}
	for _, family := range families {
		if family.GetName() != "toolgw_policy_version_resolutions_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "result" && label.GetValue() == result {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// lastLog is the newest log line as a map.
func (r *versionRig) lastLog(t testing.TB) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(r.logs.String()), "\n")
	var out map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &out); err != nil {
		t.Fatalf("log line %q: %v", lines[len(lines)-1], err)
	}
	return out
}

// ---- the checks ---------------------------------------------------------------------------

// TestPolicyVersionChecksAndReasons: a row is usable only when every check passes; each
// alteration is refused at the documented check with the documented reason, the refusal names
// the check in a fixed log line that carries nothing of the tenant, the overlay, the key or
// the signature, and nothing refused is ever evaluated.
func TestPolicyVersionChecksAndReasons(t *testing.T) {
	const allowsRead = `{"capabilities":[{"capability":"dataset.read","principal_types":["user"],"max_risk":"low"}]}`
	r := newVersionRig(t)
	other := newPolicySigning(t)
	good := publishedRow(t, r.keys.signer, tenantA, 3, allowsRead)

	// The row as published is enforced and labelled.
	r.source.set(tenantA, good)
	got := r.resolved(t, tenantA)
	if got.refused != nil || got.version == nil || got.version.number != 3 {
		t.Fatalf("published row: %+v", got)
	}
	if want := "tool-access-v3@" + good.ContentDigest; got.version.label != want || !strings.HasPrefix(good.ContentDigest, "sha256:") {
		t.Fatalf("label = %q, want %q", got.version.label, want)
	}

	// consistent recomputes the unsigned content digest after a signed column changed, so the
	// alteration is caught by the signature and not earlier by a digest that no longer fits.
	consistent := func(row PolicyVersionRow) PolicyVersionRow {
		if digest, err := policyversion.ContentDigest(row.TemplateID, row.TemplateDigest, row.OverlayDigest); err == nil {
			row.ContentDigest = digest
		}
		return row
	}
	otherOverlay := `{"capabilities":[{"capability":"dataset.write","principal_types":["user"],"max_risk":"medium"}]}`
	otherDigest, err := policyversion.OverlayDigest([]byte(otherOverlay))
	if err != nil {
		t.Fatal(err)
	}
	flipped := []byte(good.Signature)
	if flipped[20] == 'A' {
		flipped[20] = 'B'
	} else {
		flipped[20] = 'A'
	}
	tpl, err := policytemplates.Get(policyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	unknownDigest := policyversion.SourceDigest([]byte(tpl.Source + "\n# changed in a later release\n"))

	for _, tc := range []struct {
		name   string
		tenant string
		row    func() PolicyVersionRow
		check  string
		reason string
	}{
		{name: "overlay tampered", row: func() PolicyVersionRow { row := good; row.Overlay = []byte(otherOverlay); return row },
			check: checkOverlayDigest, reason: reasonPolicyVersionInvalid},
		{name: "overlay and its digest tampered", row: func() PolicyVersionRow {
			row := good
			row.Overlay, row.OverlayDigest = []byte(otherOverlay), otherDigest
			return row
		}, check: checkContentDigest, reason: reasonPolicyVersionInvalid},
		{name: "overlay and both digests tampered", row: func() PolicyVersionRow {
			row := good
			row.Overlay, row.OverlayDigest = []byte(otherOverlay), otherDigest
			return consistent(row)
		}, check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "overlay missing or larger than any overlay", row: func() PolicyVersionRow { row := good; row.Overlay = nil; return row },
			check: checkOverlayDigest, reason: reasonPolicyVersionInvalid},
		{name: "overlay not JSON", row: func() PolicyVersionRow { row := good; row.Overlay = []byte(`{"capabilities":`); return row },
			check: checkOverlayDigest, reason: reasonPolicyVersionInvalid},
		{name: "content digest tampered", row: func() PolicyVersionRow { row := good; row.ContentDigest = otherDigest; return row },
			check: checkContentDigest, reason: reasonPolicyVersionInvalid},
		{name: "signature tampered", row: func() PolicyVersionRow { row := good; row.Signature = string(flipped); return row },
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signature empty", row: func() PolicyVersionRow { row := good; row.Signature = ""; return row },
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signed field: version", row: func() PolicyVersionRow { row := good; row.Version = 4; return row },
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signed field: template id", row: func() PolicyVersionRow { row := good; row.TemplateID = "tool-access-two"; return consistent(row) },
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signed field: template digest", row: func() PolicyVersionRow { row := good; row.TemplateDigest = unknownDigest; return consistent(row) },
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signed field: overlay digest", row: func() PolicyVersionRow { row := good; row.OverlayDigest = otherDigest; return consistent(row) },
			check: checkOverlayDigest, reason: reasonPolicyVersionInvalid},
		{name: "signed field: published at", row: func() PolicyVersionRow {
			row := good
			row.PublishedAt = row.PublishedAt.Add(time.Microsecond)
			return row
		},
			check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "signed field: published at finer than a microsecond", row: func() PolicyVersionRow {
			row := good
			row.PublishedAt = row.PublishedAt.Add(time.Nanosecond)
			return row
		}, check: checkSignedFields, reason: reasonPolicyVersionInvalid},
		{name: "signed field: tenant (a row copied from another tenant)", tenant: tenantB, row: func() PolicyVersionRow {
			row := good // published for tenant A, stored under tenant B
			row.TenantID = tenantB
			return row
		}, check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "a row of another tenant", tenant: tenantB, row: func() PolicyVersionRow { return good },
			check: checkTenant, reason: reasonPolicyVersionInvalid},
		{name: "unknown key", row: func() PolicyVersionRow { return publishedRow(t, other.signer, tenantA, 3, allowsRead) },
			check: checkSigningKey, reason: reasonPolicyVersionInvalid},
		{name: "key id of a trusted key on another key's signature", row: func() PolicyVersionRow {
			row := publishedRow(t, other.signer, tenantA, 3, allowsRead)
			row.SigningKeyID = r.keys.signer.KeyID()
			return row
		}, check: checkSignature, reason: reasonPolicyVersionInvalid},
		{name: "malformed key id", row: func() PolicyVersionRow { row := good; row.SigningKeyID = "local-policy-1"; return row },
			check: checkSignedFields, reason: reasonPolicyVersionInvalid},
		{name: "version out of range", row: func() PolicyVersionRow { row := good; row.Version = 0; return row },
			check: checkRewound, reason: reasonPolicyVersionRewound},
		{name: "template id this binary does not ship", row: func() PolicyVersionRow {
			row := good
			row.TemplateID = "tool-access-two"
			return signRow(t, r.keys.signer, tenantA, row)
		}, check: checkTemplateID, reason: reasonPolicyTemplateUnavailable},
		{name: "template digest that is not the embedded one", row: func() PolicyVersionRow {
			row := good
			row.TemplateDigest = unknownDigest
			return signRow(t, r.keys.signer, tenantA, row)
		}, check: checkTemplateDigest, reason: reasonPolicyTemplateUnavailable},
		{name: "overlay the schema refuses", row: func() PolicyVersionRow {
			row := good
			row.Overlay = []byte(`{"capabilities":[{"capability":"dataset.read","principal_types":["user"],"max_risk":"high"}]}`)
			return signRow(t, r.keys.signer, tenantA, row)
		}, check: checkOverlaySchema, reason: reasonPolicyVersionInvalid},
		{name: "overlay with a property the schema does not know", row: func() PolicyVersionRow {
			row := good
			row.Overlay = []byte(`{"capabilities":[],"allow_everything":true}`)
			return signRow(t, r.keys.signer, tenantA, row)
		}, check: checkOverlaySchema, reason: reasonPolicyVersionInvalid},
		{name: "overlay with two rules for one capability", row: func() PolicyVersionRow {
			row := good
			row.Overlay = []byte(`{"capabilities":[{"capability":"dataset.read","principal_types":["user"],"max_risk":"low"},` +
				`{"capability":"dataset.read","principal_types":["agent"],"max_risk":"medium"}]}`)
			return signRow(t, r.keys.signer, tenantA, row)
		}, check: checkOverlaySchema, reason: reasonPolicyVersionInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := tc.tenant
			if tenant == "" {
				tenant = tenantA
			}
			row := tc.row()
			r.source.set(tenant, row)
			before, logged := r.count(tc.reason), r.logs.Len()
			got := r.resolved(t, tenant)
			if got.version != nil || got.refused == nil || got.refused.check != tc.check || got.refused.reason != tc.reason {
				t.Fatalf("resolution = version %v refused %+v, want check %s reason %s", got.version, got.refused, tc.check, tc.reason)
			}
			if r.count(tc.reason) != before+1 {
				t.Fatalf("%s counted %v times, want %v", tc.reason, r.count(tc.reason), before+1)
			}
			line := r.lastLog(t)
			if line["msg"] != "toolgw."+tc.reason || line["check"] != tc.check || line["level"] != "ERROR" {
				t.Fatalf("log line = %v", line)
			}
			fresh := r.logs.String()[logged:]
			for _, secret := range []string{tenantA, tenantB, row.Signature, good.Signature, row.SigningKeyID, row.OverlayDigest, "dataset.read", "dataset.write", "capabilities"} {
				if secret != "" && strings.Contains(fresh, secret) {
					t.Fatalf("log line carries %q: %s", secret, fresh)
				}
			}
			if id, _ := line["template_id"].(string); id != "" && !policyversion.ValidTemplateID(id) {
				t.Fatalf("log line carries a template id that is not one: %q", id)
			}
		})
		// The tenant recovers with the published row (the floor is 3, the row is 3).
		r.source.set(tenantA, good)
		r.source.remove(tenantB)
	}
	if got := r.resolved(t, tenantA); got.version == nil {
		t.Fatalf("the published row is not usable after the alterations: %+v", got.refused)
	}

	// A template id that is not one never reaches a log line.
	odd := good
	odd.TemplateID = "Tool Access\n\"injected\""
	r.source.set(tenantA, odd)
	if got := r.resolved(t, tenantA); got.refused == nil || r.lastLog(t)["template_id"] != "" {
		t.Fatalf("odd template id: %+v log %v", got, r.lastLog(t))
	}
}

// TestPolicyVersionNoKey: without a trusted key a tenant that has a version row is refused and
// a tenant with no row keeps the platform default.
func TestPolicyVersionNoKey(t *testing.T) {
	keys, source, logs := newPolicySigning(t), &memVersions{}, &bytes.Buffer{}
	p, err := NewTenantPolicy(TenantPolicyOptions{Source: source, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	source.set(tenantA, publishedRow(t, keys.signer, tenantA, 1, overlayOf([]string{"dataset.read"})))
	got, err := p.resolve(boundTo(t, tenantA))
	if err != nil || got.version != nil || got.refused == nil || got.refused.check != checkNoKey || got.refused.reason != reasonPolicyVersionInvalid {
		t.Fatalf("tenant with a version and no key = %+v, %v", got, err)
	}
	if got, err = p.resolve(boundTo(t, tenantB)); err != nil || got.version != nil || got.refused != nil {
		t.Fatalf("tenant without a version and no key = %+v, %v", got, err)
	}
	if !strings.Contains(logs.String(), `"check":"no_key"`) {
		t.Fatalf("no log line for the missing key: %s", logs.String())
	}
}

// TestPolicyVersionRewind: the gateway never goes below a number it verified. A lower current
// row, and no row at all, are refused as rewound, also when the lower row is itself valid, and
// also after a version whose template this binary does not ship; the memory is per tenant.
func TestPolicyVersionRewind(t *testing.T) {
	r := newVersionRig(t)
	overlay := overlayOf([]string{"dataset.read"})
	v2, v3, v4 := publishedRow(t, r.keys.signer, tenantA, 2, overlay), publishedRow(t, r.keys.signer, tenantA, 3, overlay), publishedRow(t, r.keys.signer, tenantA, 4, overlay)

	// Before anything was verified, version 2 is simply the current version.
	r.source.set(tenantA, v2)
	if got := r.resolved(t, tenantA); got.version == nil || got.version.number != 2 {
		t.Fatalf("v2 = %+v", got)
	}
	r.source.set(tenantA, v3)
	if got := r.resolved(t, tenantA); got.version == nil || got.version.number != 3 {
		t.Fatalf("v3 = %+v", got)
	}
	// The table is rewound to the still valid version 2.
	r.source.set(tenantA, v2)
	got := r.resolved(t, tenantA)
	if got.version != nil || got.refused == nil || got.refused.reason != reasonPolicyVersionRewound || got.refused.check != checkRewound {
		t.Fatalf("rewound to v2 = %+v", got)
	}
	if line := r.lastLog(t); line["msg"] != "toolgw.policy_version_rewound" || line["version"] != float64(2) || line["verified_version"] != float64(3) {
		t.Fatalf("rewind log = %v", line)
	}
	// Every row gone: not the platform default.
	r.source.remove(tenantA)
	if got = r.resolved(t, tenantA); got.version != nil || got.refused == nil || got.refused.reason != reasonPolicyVersionRewound {
		t.Fatalf("rewound to nothing = %+v", got)
	}
	// Another tenant is not affected by tenant A's floor.
	r.source.set(tenantB, publishedRow(t, r.keys.signer, tenantB, 1, overlay))
	if got = r.resolved(t, tenantB); got.version == nil || got.version.number != 1 {
		t.Fatalf("tenant B v1 = %+v", got)
	}
	// The same number again, and a higher one, are accepted.
	r.source.set(tenantA, v3)
	if got = r.resolved(t, tenantA); got.version == nil || got.version.number != 3 {
		t.Fatalf("v3 again = %+v", got)
	}
	r.source.set(tenantA, v4)
	if got = r.resolved(t, tenantA); got.version == nil || got.version.number != 4 {
		t.Fatalf("v4 = %+v", got)
	}

	// A signed version 5 for a template digest this binary does not ship is refused, and it
	// still raises the floor: going back to version 4 is a rewind, not a recovery.
	tpl, err := policytemplates.Get(policyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	v5 := v4
	v5.Version, v5.TemplateDigest = 5, policyversion.SourceDigest([]byte(tpl.Source+"\n# next release\n"))
	r.source.set(tenantA, signRow(t, r.keys.signer, tenantA, v5))
	if got = r.resolved(t, tenantA); got.refused == nil || got.refused.reason != reasonPolicyTemplateUnavailable {
		t.Fatalf("v5 for another template digest = %+v", got)
	}
	r.source.set(tenantA, v4)
	if got = r.resolved(t, tenantA); got.refused == nil || got.refused.reason != reasonPolicyVersionRewound {
		t.Fatalf("back to v4 after a verified v5 = %+v", got)
	}

	// A forged higher number does not raise the floor: only a verified one does.
	forged := v4
	forged.Version = 9
	r.source.set(tenantA, forged)
	if got = r.resolved(t, tenantA); got.refused == nil || got.refused.reason != reasonPolicyVersionInvalid {
		t.Fatalf("forged v9 = %+v", got)
	}
	v6 := publishedRow(t, r.keys.signer, tenantA, 6, overlay)
	r.source.set(tenantA, v6)
	if got = r.resolved(t, tenantA); got.version == nil || got.version.number != 6 {
		t.Fatalf("v6 after a forged v9 = %+v", got)
	}

	// A new process has no memory: the floor does not survive a restart.
	restarted, err := NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier, Source: r.source, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	r.source.set(tenantA, v2)
	if got, err := restarted.resolve(boundTo(t, tenantA)); err != nil || got.version == nil || got.version.number != 2 {
		t.Fatalf("v2 in a new process = %+v, %v", got, err)
	}
}

// TestPolicyVersionCache: a result is reused for less than the cache time and never longer; a
// new version is picked up after it and not before; "no version" and a refusal are cached the
// same way; a failed read is an error, is not cached and never falls back to the entry that
// just expired.
func TestPolicyVersionCache(t *testing.T) {
	r := newVersionRig(t)
	ctx := boundTo(t, tenantA)
	resolve := func() policyResolution {
		t.Helper()
		got, err := r.policy.resolve(ctx)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		return got
	}
	// No version: read once, then cached.
	if got := resolve(); got.version != nil || got.refused != nil || r.source.readCount() != 1 {
		t.Fatalf("no version = %+v after %d reads", got, r.source.readCount())
	}
	v1 := publishedRow(t, r.keys.signer, tenantA, 1, overlayOf([]string{"dataset.read"}))
	r.source.set(tenantA, v1)
	r.clock.advance(MaxPolicyVersionCacheTTL - time.Millisecond)
	if got := resolve(); got.version != nil || r.source.readCount() != 1 {
		t.Fatalf("a published version was enforced before the cache time: %+v after %d reads", got, r.source.readCount())
	}
	r.clock.advance(time.Millisecond)
	if got := resolve(); got.version == nil || got.version.number != 1 || r.source.readCount() != 2 {
		t.Fatalf("after the cache time = %+v after %d reads", got, r.source.readCount())
	}
	// A second version: not before the cache time, and at it.
	v2 := publishedRow(t, r.keys.signer, tenantA, 2, overlayOf([]string{"dataset.write"}))
	r.source.set(tenantA, v2)
	r.clock.advance(MaxPolicyVersionCacheTTL - time.Nanosecond)
	if got := resolve(); got.version.number != 1 || r.source.readCount() != 2 {
		t.Fatalf("version 2 before the cache time = v%d after %d reads", got.version.number, r.source.readCount())
	}
	r.clock.advance(time.Nanosecond)
	if got := resolve(); got.version.number != 2 || r.source.readCount() != 3 {
		t.Fatalf("version 2 at the cache time = v%d after %d reads", got.version.number, r.source.readCount())
	}
	// A refusal is cached as a refusal, and a repaired row is picked up after the cache time.
	broken := v2
	broken.Signature = ""
	r.source.set(tenantA, broken)
	r.clock.advance(MaxPolicyVersionCacheTTL)
	for i := 0; i < 3; i++ {
		if got := resolve(); got.refused == nil || got.version != nil {
			t.Fatalf("broken row = %+v", got)
		}
	}
	if r.source.readCount() != 4 || r.count(reasonPolicyVersionInvalid) != 1 {
		t.Fatalf("a refused row cost %d reads and %v verifications, want one of each", r.source.readCount()-3, r.count(reasonPolicyVersionInvalid))
	}
	r.source.set(tenantA, v2)
	if got := resolve(); got.refused == nil {
		t.Fatal("a refusal was dropped before the cache time")
	}
	r.clock.advance(MaxPolicyVersionCacheTTL)
	if got := resolve(); got.version == nil || got.version.number != 2 {
		t.Fatalf("repaired row = %+v", got)
	}
	// A failed read: an error, for as long as it fails; the expired entry is never used.
	r.source.fail(errors.New("database down"))
	if got := resolve(); got.version == nil {
		t.Fatal("the cached version was dropped before its time")
	}
	r.clock.advance(MaxPolicyVersionCacheTTL)
	for i := 0; i < 2; i++ {
		if got, err := r.policy.resolve(ctx); !errors.Is(err, ErrDependency) || got.version != nil || got.refused != nil {
			t.Fatalf("failed read = %+v, %v", got, err)
		}
	}
	if r.count(resolutionUnavailable) != 2 {
		t.Fatalf("a failed read was cached: %v counted", r.count(resolutionUnavailable))
	}
	r.source.fail(nil)
	if got := resolve(); got.version == nil || got.version.number != 2 {
		t.Fatalf("after the database is back = %+v", got)
	}
	// A clock that goes back makes an entry stale, never younger.
	reads := r.source.readCount()
	r.clock.set(r.clock.Now().Add(-time.Hour))
	if resolve(); r.source.readCount() != reads+1 {
		t.Fatal("an entry from the future was reused")
	}
	// A cancelled caller gets an error, not a decision.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	r.clock.advance(MaxPolicyVersionCacheTTL)
	if _, err := r.policy.resolve(cancelled); !errors.Is(err, ErrDependency) {
		t.Fatalf("cancelled resolve = %v", err)
	}
	// No tenant, no resolution.
	if _, err := r.policy.resolve(context.Background()); !errors.Is(err, ErrDependency) {
		t.Fatalf("resolve without a tenant = %v", err)
	}

	// The cache time is at most ten seconds.
	for _, ttl := range []time.Duration{-time.Second, MaxPolicyVersionCacheTTL + time.Nanosecond, time.Hour} {
		if _, err := NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier, Source: r.source, CacheTTL: ttl}); err == nil {
			t.Fatalf("cache time %s accepted", ttl)
		}
	}
	short, err := NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier, Source: r.source, CacheTTL: time.Second, Now: r.clock.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	reads = r.source.readCount()
	for _, step := range []time.Duration{0, 999 * time.Millisecond, time.Millisecond} {
		r.clock.advance(step)
		if _, err = short.resolve(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if r.source.readCount() != reads+2 {
		t.Fatalf("a one second cache read %d times in 1s, want 2", r.source.readCount()-reads)
	}
	if _, err = NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier}); err == nil {
		t.Fatal("a tenant policy without a source was built")
	}
}

// TestPolicyVersionSlowReadAgesTheEntry: the age of an entry counts from before its row was
// read, so a slow read cannot stretch the time a version stays enforced.
func TestPolicyVersionSlowReadAgesTheEntry(t *testing.T) {
	r := newVersionRig(t)
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 1, overlayOf([]string{"dataset.read"})))
	slow := &slowVersions{inner: r.source, clock: r.clock, takes: 4 * time.Second}
	p, err := NewTenantPolicy(TenantPolicyOptions{Verifier: r.keys.verifier, Source: slow, Now: r.clock.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := boundTo(t, tenantA)
	if _, err = p.resolve(ctx); err != nil { // read from t0 to t0+4s
		t.Fatal(err)
	}
	r.clock.advance(6 * time.Second) // t0+10s: ten seconds after the read began
	if _, err = p.resolve(ctx); err != nil {
		t.Fatal(err)
	}
	if r.source.readCount() != 2 {
		t.Fatalf("reads = %d, want a second read ten seconds after the first began", r.source.readCount())
	}
}

type slowVersions struct {
	inner PolicyVersionSource
	clock *stepClock
	takes time.Duration
}

func (s *slowVersions) CurrentPolicyVersion(ctx context.Context) (PolicyVersionRow, bool, error) {
	s.clock.advance(s.takes)
	return s.inner.CurrentPolicyVersion(ctx)
}

// TestPolicyVersionEvaluatorCache: one prepared evaluator per template and overlay, shared by
// tenants and by versions with the same content, never keyed by the signature; the cache is
// bounded.
func TestPolicyVersionEvaluatorCache(t *testing.T) {
	r := newVersionRig(t)
	overlay := overlayOf([]string{"dataset.read"})
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 1, overlay))
	r.source.set(tenantB, publishedRow(t, r.keys.signer, tenantB, 7, overlay))
	a, b := r.resolved(t, tenantA), r.resolved(t, tenantB)
	if a.version == nil || b.version == nil || a.version.eval != b.version.eval {
		t.Fatalf("two tenants with one content do not share an evaluator: %+v %+v", a, b)
	}
	if a.version.label == b.version.label || !strings.HasPrefix(a.version.label, "tool-access-v1@sha256:") || !strings.HasPrefix(b.version.label, "tool-access-v7@sha256:") {
		t.Fatalf("labels = %q, %q", a.version.label, b.version.label)
	}
	// The same content republished (a second signature over other signed fields) reuses it.
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 2, overlay))
	if again := r.resolved(t, tenantA); again.version == nil || again.version.eval != a.version.eval || len(r.policy.evaluators) != 1 {
		t.Fatalf("a republished content compiled again: %d evaluators", len(r.policy.evaluators))
	}
	// Other content, another evaluator.
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 3, overlayOf([]string{"dataset.write"})))
	if other := r.resolved(t, tenantA); other.version == nil || other.version.eval == a.version.eval || len(r.policy.evaluators) != 2 {
		t.Fatalf("another overlay shares the evaluator: %d evaluators", len(r.policy.evaluators))
	}
	// Bounded: more distinct contents than the bound leave the bound, and the content in use
	// most recently is still there.
	for i := 0; i < maxPolicyEvaluators+5; i++ {
		r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 4+i, overlayOf([]string{fmt.Sprintf("tool.number%d", i)})))
		if got := r.resolved(t, tenantA); got.version == nil {
			t.Fatalf("version %d: %+v", 4+i, got.refused)
		}
	}
	if len(r.policy.evaluators) != maxPolicyEvaluators {
		t.Fatalf("evaluators kept = %d, want %d", len(r.policy.evaluators), maxPolicyEvaluators)
	}
	last := r.resolved(t, tenantA)
	found := false
	for _, entry := range r.policy.evaluators {
		found = found || entry.eval == last.version.eval
	}
	if !found {
		t.Fatal("the evaluator in use was evicted")
	}
}

// TestPolicyVersionIdleTenantsReleaseTheirVersion: a tenant that stopped calling does not pin
// its resolved version, and keeps its rewind floor.
func TestPolicyVersionIdleTenantsReleaseTheirVersion(t *testing.T) {
	r := newVersionRig(t)
	overlay := overlayOf([]string{"dataset.read"})
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 5, overlay))
	if got := r.resolved(t, tenantA); got.version == nil {
		t.Fatalf("%+v", got)
	}
	r.clock.advance(2 * MaxPolicyVersionCacheTTL)
	if _, err := r.policy.resolve(boundTo(t, tenantB)); err != nil { // any other call sweeps
		t.Fatal(err)
	}
	st := r.policy.tenants[tenantA]
	if st.cached || st.resolved.version != nil || st.floor != 5 {
		t.Fatalf("idle tenant state = cached %t version %v floor %d", st.cached, st.resolved.version, st.floor)
	}
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 4, overlay))
	if got := r.resolved(t, tenantA); got.refused == nil || got.refused.reason != reasonPolicyVersionRewound {
		t.Fatalf("the floor of an idle tenant was lost: %+v", got)
	}
}

// TestPolicyVersionConcurrentResolution: many callers of one tenant at expiry read and verify
// once, and all get the same version (run with -race).
func TestPolicyVersionConcurrentResolution(t *testing.T) {
	r := newVersionRig(t)
	r.source.set(tenantA, publishedRow(t, r.keys.signer, tenantA, 1, overlayOf([]string{"dataset.read"})))
	r.source.set(tenantB, publishedRow(t, r.keys.signer, tenantB, 1, overlayOf([]string{"dataset.write"})))
	var wg sync.WaitGroup
	versions := make([]*tenantVersion, 64)
	for i := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tenant := tenantA
			if i%2 == 1 {
				tenant = tenantB
			}
			got, err := r.policy.resolve(boundTo(t, tenant))
			if err == nil {
				versions[i] = got.version
			}
		}()
	}
	wg.Wait()
	for i, v := range versions {
		if v == nil || v != versions[i%2] {
			t.Fatalf("caller %d got %v", i, v)
		}
	}
	if r.source.readCount() != 2 {
		t.Fatalf("64 callers of two tenants read %d times, want 2", r.source.readCount())
	}
}

// TestPolicyVersionJSONBTextLongerThanTheCanonicalBound: jsonb prints a space after every ":"
// and ",", so the stored text of a valid overlay near the 64 KiB bound is longer than the
// bound. The loader removes the white space before it canonicalises: such a version is usable.
func TestPolicyVersionJSONBTextLongerThanTheCanonicalBound(t *testing.T) {
	r := newVersionRig(t)
	row := publishedRow(t, r.keys.signer, tenantA, 1, largeOverlay())
	// What PostgreSQL returns for overlay::text.
	spaced := strings.NewReplacer(`":`, `": `, `,"`, `, "`, `},{`, `}, {`).Replace(string(row.Overlay))
	if len(row.Overlay) > policyversion.MaxCanonicalBytes || len(spaced) <= policyversion.MaxCanonicalBytes || len(spaced) > maxPolicyOverlayText {
		t.Fatalf("fixture: canonical %d bytes, as jsonb text %d bytes", len(row.Overlay), len(spaced))
	}
	if _, err := policyversion.OverlayDigest([]byte(spaced)); err == nil {
		t.Fatal("fixture: the contract's digest takes the jsonb text as it is; this test no longer shows anything")
	}
	row.Overlay = []byte(spaced)
	r.source.set(tenantA, row)
	if got := r.resolved(t, tenantA); got.version == nil {
		t.Fatalf("a valid overlay near the bound is refused: %+v", got.refused)
	}
}

// TestPolicyVersionContractVector: the committed test vector of the signature contract
// (internal/shared/contracts/policyversion/testdata/vector.json) passes the gateway's own
// loader: its overlay, given unsorted as jsonb may return it, hashes to the signed digest, its
// content digest is the one its fields determine, and its signature verifies for its tenant and
// for no other. The vector names a template digest of its own, so the loader then refuses it as
// a template this binary does not ship, which is the stranded case with a real signature.
func TestPolicyVersionContractVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "shared", "contracts", "policyversion", "testdata", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		TenantID       string          `json:"tenant_id"`
		Version        int             `json:"version"`
		TemplateID     string          `json:"template_id"`
		TemplateDigest string          `json:"template_digest"`
		Overlay        json.RawMessage `json:"overlay"`
		Canonical      string          `json:"overlay_canonical"`
		OverlayDigest  string          `json:"overlay_digest"`
		ContentDigest  string          `json:"content_digest"`
		PublishedAt    string          `json:"published_at"`
		PublicKeyPEM   string          `json:"public_key_pem"`
		KeyID          string          `json:"key_id"`
		Signature      string          `json:"signature"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	keys, err := policyversion.ParsePublicKeysPEM([]byte(v.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(keys...)
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(policyversion.TimeLayout, v.PublishedAt)
	if err != nil {
		t.Fatal(err)
	}
	source := &memVersions{}
	p, err := NewTenantPolicy(TenantPolicyOptions{Verifier: verifier, Source: source, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	row := PolicyVersionRow{TenantID: v.TenantID, Version: v.Version, TemplateID: v.TemplateID, TemplateDigest: v.TemplateDigest, Overlay: v.Overlay,
		OverlayDigest: v.OverlayDigest, ContentDigest: v.ContentDigest, SigningKeyID: v.KeyID, Signature: v.Signature, PublishedAt: at}
	overlay, check := p.authenticate(v.TenantID, row)
	if check != "" {
		t.Fatalf("the contract's vector fails the gateway's loader at %q", check)
	}
	if canonical, err := policyversion.CanonicalJSON(overlay); err != nil || string(canonical) != v.Canonical {
		t.Fatalf("authenticated overlay = %s, %v; want %s", canonical, err, v.Canonical)
	}
	// The same row under another tenant is not that tenant's version.
	moved := row
	moved.TenantID = tenantA
	if _, check = p.authenticate(tenantA, moved); check != checkSignature {
		t.Fatalf("the vector under another tenant = %q, want %s", check, checkSignature)
	}
	// Through the whole loader.
	source.set(v.TenantID, row)
	got, err := p.resolve(boundTo(t, v.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := policytemplates.Get(v.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Digest == v.TemplateDigest {
		if got.version == nil || got.version.label != "tool-access-v7@"+v.ContentDigest {
			t.Fatalf("vector for the shipped template = %+v", got)
		}
		return
	}
	if got.version != nil || got.refused == nil || got.refused.reason != reasonPolicyTemplateUnavailable || got.refused.check != checkTemplateDigest {
		t.Fatalf("vector for another template digest = %+v", got)
	}
	if p.tenants[v.TenantID].floor != v.Version {
		t.Fatalf("floor = %d, want the verified %d", p.tenants[v.TenantID].floor, v.Version)
	}
}

// TestPolicyVersionReasonsPassAuditScan: the three reasons, the pre-approval reason and a
// version label pass the P0 audit secret scanner unchanged.
func TestPolicyVersionReasonsPassAuditScan(t *testing.T) {
	assertAuditSafe(t, map[string]any{"invalid": reasonPolicyVersionInvalid, "template": reasonPolicyTemplateUnavailable,
		"rewound": reasonPolicyVersionRewound, "pre_approved": reasonPreApproved,
		"label": "tool-access-v12@sha256:" + strings.Repeat("ab", 32)})
}

// ---- the first gate through the gateway ---------------------------------------------------

// newTenantHarness is newP4Harness over the unforked platform policy as the default, with a
// tenant policy.
func newTenantHarness(t testing.TB, trusted *policy.TrustedContext, identityOn bool, tenantPolicy *TenantPolicy) *harness {
	t.Helper()
	installTestHooks(t)
	resetP4Hooks()
	t.Cleanup(resetP4Hooks)
	h := &harness{caps: standardCaps(), recorder: &fakeRecorder{}, registry: prometheus.NewRegistry(), listener: newSideEffectListener(t)}
	h.executor = &listenerExecutor{url: h.listener.server.URL}
	if err := RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger(),
		IdentityPackEnabled: func(context.Context) bool { return identityOn }, TenantPolicy: tenantPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

// TestFirstGateEnforcesTheTenantVersion: with a tenant policy, a tenant without a version is
// decided by the platform default under the gateway's own label; a tenant with one is decided
// by its version alone (what the default allows is denied, what the default denies is
// allowed) under the version's label; a refused version denies every call at the policy stage
// with its reason and no side effect; an unreadable version is a 503 with no record.
func TestFirstGateEnforcesTheTenantVersion(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	r := newVersionRig(t)
	h := newTenantHarness(t, trustedUser(tenantA, principalA, low), false, r.policy)
	defaultLabel := bundleLabel(platformPolicy(t))
	read := func(key string) map[string]any {
		env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
		env["idempotency_key"] = key
		return invocation(env, 1, readArgs, false)
	}
	list := func(key string) map[string]any {
		env := envelopeDoc("acme.widget.list", "staging", "RISK_LEVEL_V1_LOW")
		env["idempotency_key"] = key
		return invocation(env, 1, readArgs, false)
	}
	user := func(stage string, reasons ...string) DecisionFacts {
		return DecisionFacts{Stage: stage, Reasons: reasons, PrincipalType: "user"}
	}

	// No version: the platform default, today's label.
	if rec := post(t, h.gw, read("d16b2-default-read")); rec.Code != 200 {
		t.Fatalf("default read = %d %s", rec.Code, rec.Body.String())
	}
	if got := lastRecord(t, h); got.PolicyBundle != defaultLabel {
		t.Fatalf("label without a version = %q, want %q", got.PolicyBundle, defaultLabel)
	}
	assertErrorV1(t, post(t, h.gw, list("d16b2-default-list")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	assertFacts(t, lastRecord(t, h), "denied", "policy_unmatched", user(StagePolicy, "unmatched"))

	// Version 1 allows the widget list and says nothing of dataset.read.
	v1 := publishedRow(t, r.keys.signer, tenantA, 1, overlayOf([]string{"acme.widget.list"}))
	r.source.set(tenantA, v1)
	r.clock.advance(MaxPolicyVersionCacheTTL)
	label := "tool-access-v1@" + v1.ContentDigest
	if rec := post(t, h.gw, list("d16b2-v1-list")); rec.Code != 200 {
		t.Fatalf("version 1 list = %d %s", rec.Code, rec.Body.String())
	}
	got := lastRecord(t, h)
	assertFacts(t, got, "allowed", "policy_allow", user(StagePolicy, "capability_allowed"))
	if got.PolicyBundle != label {
		t.Fatalf("label under version 1 = %q, want %q", got.PolicyBundle, label)
	}
	if executed := h.recorder.executed; len(executed) != 2 || executed[1].PolicyBundle != label {
		t.Fatalf("the completion record does not name the version: %+v", executed)
	}
	assertErrorV1(t, post(t, h.gw, read("d16b2-v1-read")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	got = lastRecord(t, h)
	assertFacts(t, got, "denied", "policy_unmatched", user(StagePolicy, "unmatched"))
	if got.PolicyBundle != label {
		t.Fatalf("label of a deny under version 1 = %q", got.PolicyBundle)
	}
	// A call decided before the first gate was not decided by any policy: the gateway's label.
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("nope.tool", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got = lastRecord(t, h); got.Reason != "no_capability" || got.PolicyBundle != defaultLabel {
		t.Fatalf("capability deny = %s under %q", got.Reason, got.PolicyBundle)
	}
	// The template's own fixed checks apply whatever the overlay allows: HIGH is denied.
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("acme.widget.list", "staging", "RISK_LEVEL_V1_HIGH"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got = lastRecord(t, h); got.Reason != "policy_risk_high" || got.PolicyBundle != label {
		t.Fatalf("high risk under version 1 = %s under %q", got.Reason, got.PolicyBundle)
	}

	// Each refusal: every call of the tenant is denied at the policy stage with the reason,
	// under the gateway's own label, and nothing executes.
	tpl, err := policytemplates.Get(policyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	stranded := v1
	stranded.Version, stranded.TemplateDigest = 2, policyversion.SourceDigest([]byte(tpl.Source+"\n# next release\n"))
	broken := publishedRow(t, r.keys.signer, tenantA, 3, overlayOf([]string{"acme.widget.list", "dataset.read"}))
	broken.Overlay = []byte(overlayOf([]string{"acme.widget.list", "dataset.read", "dataset.write"}))
	for i, tc := range []struct {
		reason string
		row    PolicyVersionRow
	}{
		{reasonPolicyTemplateUnavailable, signRow(t, r.keys.signer, tenantA, stranded)},
		{reasonPolicyVersionInvalid, broken},
		{reasonPolicyVersionRewound, v1},
	} {
		r.source.set(tenantA, tc.row)
		r.clock.advance(MaxPolicyVersionCacheTTL)
		effects := h.sideEffects()
		for j, body := range []map[string]any{list(fmt.Sprintf("d16b2-refused-%d-list", i)), read(fmt.Sprintf("d16b2-refused-%d-read", i))} {
			assertErrorV1(t, post(t, h.gw, body), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			got = lastRecord(t, h)
			assertFacts(t, got, "denied", tc.reason, user(StagePolicy, tc.reason))
			if got.PolicyBundle != UnverifiedPolicyLabel {
				t.Fatalf("%s call %d: label = %q, want the refusal's fixed label", tc.reason, j, got.PolicyBundle)
			}
		}
		if h.sideEffects() != effects {
			t.Fatalf("%s: a refused call had a side effect", tc.reason)
		}
	}

	// An unreadable version: 503, no record, no side effect, and no decision from the default
	// either (dataset.read is what the default would allow).
	r.source.fail(errors.New("database down"))
	r.clock.advance(MaxPolicyVersionCacheTTL)
	records, effects := len(recordsOf(h)), h.sideEffects()
	assertErrorV1(t, post(t, h.gw, read("d16b2-unreadable")), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if len(recordsOf(h)) != records || h.sideEffects() != effects {
		t.Fatal("an unreadable version wrote a record or had a side effect")
	}
	r.source.fail(nil)

	// Without Options.TenantPolicy the source is never asked, whatever the table holds.
	reads := r.source.readCount()
	plain := newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t))
	if rec := post(t, plain.gw, read("d16b2-plain")); rec.Code != 200 || lastRecord(t, plain).PolicyBundle != defaultLabel {
		t.Fatalf("gateway without a tenant policy = %d", rec.Code)
	}
	if r.source.readCount() != reads {
		t.Fatal("a gateway without a tenant policy read a version")
	}
}

// TestFirstGateNeverTakesTheTenantFromTheRequest: the version is the authenticated tenant's.
// An envelope naming another tenant is refused before the first gate and reads nothing of
// that tenant.
func TestFirstGateNeverTakesTheTenantFromTheRequest(t *testing.T) {
	r := newVersionRig(t)
	r.source.set(tenantB, publishedRow(t, r.keys.signer, tenantB, 1, overlayOf([]string{"acme.widget.list"})))
	h := newTenantHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), false, r.policy)
	env := envelopeDoc("acme.widget.list", "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"] = tenantB
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 404, "ERROR_CODE_V1_NOT_FOUND")
	if r.source.readCount() != 0 {
		t.Fatal("a version was read for a call that named another tenant")
	}
	// Tenant A itself has no version: its own call is decided by the default, which denies.
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("acme.widget.list", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h); got.Reason != "policy_unmatched" {
		t.Fatalf("tenant A under tenant B's version? reason %s", got.Reason)
	}
}
