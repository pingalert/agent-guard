//go:build integration

package policystudio

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// The studio never works from a version row it cannot verify. The rows are
// altered the only way there is: by the test's superuser, in a transaction with the guard
// trigger off (session_replication_role = replica), as the Tool Gateway's tests and the live
// round's tamper script do. Every alteration is put back.

// Alterations of one stored version (the SET list of an UPDATE).
const (
	// alterOverlay is the live round's: one byte of the overlay, digests and signature left.
	alterOverlay       = `overlay = replace(overlay::text, 'crm.export', 'crm.exporu')::jsonb`
	alterSignature     = `signature = 'AAAA' || substr(signature, 5)`
	alterContentDigest = `content_digest = 'sha256:' || repeat('0', 64)`
	alterOverlayDigest = `overlay_digest = 'sha256:' || repeat('0', 64)`
	alterKeyID         = `signing_key_id = repeat('ab', 32)`
	// alterBeyondCompare leaves an overlay that has no canonical form (a fraction).
	alterBeyondCompare = `overlay = overlay || '{"limit": 1.5}'::jsonb`

	toldStored = SummaryCurrentUnverified + "; compared with its stored content: "
)

// alterVersion rewrites columns of version n and returns what puts the row back exactly as it
// was published; that also runs when the test ends.
func (h *harness) alterVersion(t *testing.T, tenant string, n int, set string) (restore func()) {
	t.Helper()
	asSuperuser := func(query string, args ...any) {
		t.Helper()
		tx, err := h.fx.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err = tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		result, err := tx.Exec(query, args...)
		if err != nil {
			t.Fatalf("alter version %d: %v", n, err)
		}
		if rows, _ := result.RowsAffected(); rows != 1 {
			t.Fatalf("alter version %d changed %d rows", n, rows)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	before := h.stored(t, tenant, n)
	asSuperuser(`UPDATE policy_versions SET `+set+` WHERE tenant_id = $1 AND version = $2`, tenant, n)
	done := false
	restore = func() {
		t.Helper()
		if done {
			return
		}
		done = true
		asSuperuser(`UPDATE policy_versions SET overlay = $3::jsonb, overlay_digest = $4, content_digest = $5, signing_key_id = $6, signature = $7
			WHERE tenant_id = $1 AND version = $2`, tenant, n, before.overlay, before.signed.OverlayDigest, before.contentDigest, before.keyID, before.signature)
		if err := h.verify(h.stored(t, tenant, n)); err != nil {
			t.Fatalf("version %d was not restored: %v", n, err)
		}
	}
	t.Cleanup(restore)
	return restore
}

// rolledBack is a new tenant with three versions, as the live round's tenant had: 1 denies
// crm.export (demoOverlay), 2 is another policy, 3 is a rollback to 1. Versions 1 and 3 hold
// the same content under the same content digest.
func (h *harness) rolledBack(t *testing.T) string {
	t.Helper()
	tenant := newTenant(t)
	h.publish(t, tenant, demoOverlay)
	h.publish(t, tenant, overlayAllowing("kb.search", "crm.export"))
	rolled := h.must(t, operator(tenant), http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
	h.approve(t, tenant, rolled["change_request_id"].(string))
	if outcome := h.execute(t, tenant, rolled["change_request_id"].(string)); outcome != sod.ExecExecuted {
		t.Fatalf("execute rollback = %s", outcome)
	}
	if first, third := h.stored(t, tenant, 1), h.stored(t, tenant, 3); first.contentDigest != third.contentDigest {
		t.Fatalf("versions 1 and 3 differ: %s %s", first.contentDigest, third.contentDigest)
	}
	return tenant
}

func (h *harness) refusedWith(t *testing.T, a actorSpec, method, path, body, reason string) {
	t.Helper()
	if code, out := h.do(t, a, method, path, body); code != http.StatusPreconditionFailed || details(out) != "["+reason+"]" || out["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" {
		t.Fatalf("%s %s %s = %d %v, want 412 %s", method, path, body, code, out, reason)
	}
}

func (h *harness) payload(t *testing.T, tenant, changeID string) map[string]any {
	t.Helper()
	change, err := h.changes.Get(as(t, auditor(tenant)), changeID)
	if err != nil {
		t.Fatal(err)
	}
	return change.Payload
}

// currentVersion is GET /v1/policy/versions/current's version.
func (h *harness) currentVersion(t *testing.T, tenant string) map[string]any {
	t.Helper()
	return h.must(t, auditor(tenant), http.StatusOK, "GET", "/v1/policy/versions/current", "")["version"].(map[string]any)
}

func denied(version map[string]any) string {
	return fmt.Sprint(version["overlay"].(map[string]any)["deny_capabilities"])
}

func sideOf(diff map[string]any, name string) map[string]any { return diff[name].(map[string]any) }

// publishedAs approves and executes a change request and returns the version it published,
// which must verify the way the gateway verifies it and be the tenant's current version.
func (h *harness) publishedAs(t *testing.T, tenant, changeID string, n int) storedVersion {
	t.Helper()
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s, publish audit %v", outcome, h.audits(t, tenant)[ActionPublish])
	}
	v := h.stored(t, tenant, n)
	if err := h.verify(v); err != nil {
		t.Fatalf("version %d does not verify: %v", n, err)
	}
	if current := h.currentVersion(t, tenant); current["version"] != float64(n) || current["signature_status"] != SignatureVerified {
		t.Fatalf("current after publishing version %d: %v", n, current)
	}
	return v
}

// refusedPublish executes an approved change request that must publish nothing, and asserts what
// the refusal leaves behind: the request failed, the draft back in editing with the reason, one
// audit row, no version.
func (h *harness) refusedPublish(t *testing.T, tenant, draftID, changeID, reason string, versions int) {
	t.Helper()
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed {
		t.Fatalf("execute = %s, want failed (%s)", outcome, reason)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != versions {
		t.Fatalf("%d versions after the refusal, want %d", n, versions)
	}
	draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+draftID, "")
	if draft["state"] != StateDraft || draft["publish_failure"] != reason || draft["change_request_id"] != nil || draft["published_version"] != nil {
		t.Fatalf("draft after the refusal %v", draft)
	}
	rows := h.audits(t, tenant)[ActionPublish]
	if last := rows[len(rows)-1]; last["_outcome"] != "refused" || last["reason"] != reason || last["version"] != nil {
		t.Fatalf("publish audit rows %v", rows)
	}
	// The burnt approval is never executed again.
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != versions {
		t.Fatalf("second execute = %s", outcome)
	}
}

// TestStudioNeverWorksFromAnUnverifiedCurrentVersion is the sequence of the live round
// (defect-studio-trusts-unverified-current-version.md), request by request, with the answers
// the studio must give now: nothing is copied from the altered row; no change against it is
// "no change" and every change request says that the current version failed verification; and
// a rollback to the last verified version, which the round found refused as no_change, repairs
// the tenant in one step. It runs on the frozen clock and on one that advances.
func TestStudioNeverWorksFromAnUnverifiedCurrentVersion(t *testing.T) {
	for name, options := range map[string]harnessOptions{"frozen clock": {}, "advancing clock": {ticking: true}} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, mustFixture(t), options)
			tenant := h.rolledBack(t)
			op, aud := operator(tenant), auditor(tenant)
			restore := h.alterVersion(t, tenant, 3, alterOverlay)
			rows := func(table string) int {
				return h.count(t, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, tenant)
			}

			// What the round read: the current version is reported invalid, under the content
			// digest it was published with; version 1 has that digest and verifies.
			first := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/versions/1", "")
			current := h.currentVersion(t, tenant)
			if current["version"] != float64(3) || current["signature_status"] != SignatureInvalid || current["content_digest"] != first["content_digest"] ||
				denied(current) != "[crm.exporu]" {
				t.Fatalf("the altered current version %v", current)
			}
			if first["signature_status"] != SignatureVerified || denied(first) != "[crm.export]" {
				t.Fatalf("version 1 %v", first)
			}

			// Nothing is copied from the altered row: not into a draft, not into a rollback.
			drafts, changes := rows("policy_drafts"), rows("sod_change_requests")
			h.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"current"}`, ReasonCurrentUnverified)
			h.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"version","version":3}`, ReasonSourceUnverified)
			h.refusedWith(t, op, "POST", "/v1/policy/versions/3/rollback", "", ReasonSourceUnverified)
			if rows("policy_drafts") != drafts || rows("sod_change_requests") != changes {
				t.Fatal("a refused copy wrote a draft or a change request")
			}

			// The altered content, typed by hand: the round's draft read "identical, no changes"
			// and its change request said "no changes". It is a change, and both say what it is
			// measured against.
			typed := h.draftWith(t, tenant, strings.Replace(demoOverlay, "crm.export", "crm.exporu", 1), nil)
			typedPath := "/v1/policy/drafts/" + typed["id"].(string)
			diff := h.must(t, aud, http.StatusOK, "GET", typedPath+"/diff", "")
			if diff["identical"] != false || diff["summary"] != toldStored+"no changes" || len(diff["sections"].([]any)) != 0 ||
				sideOf(diff, "from")["version"] != float64(3) || sideOf(diff, "from")["signature_status"] != SignatureInvalid {
				t.Fatalf("diff of the altered content %v", diff)
			}
			if _, has := sideOf(diff, "to")["signature_status"]; has {
				t.Fatalf("a draft side carries a signature status: %v", diff["to"])
			}
			if tested := h.must(t, op, http.StatusOK, "POST", typedPath+"/test", ""); tested["can_propose"] != true {
				t.Fatalf("test run %v", tested["test_run"])
			}
			typedChange := h.must(t, op, http.StatusOK, "POST", typedPath+"/propose", "")["change_request_id"].(string)
			if p := h.payload(t, tenant, typedChange); p["summary"] != toldStored+"no changes" || p["base_version"] != float64(3) || p["action"] != "publish" {
				t.Fatalf("change request for the altered content %v", p)
			}
			if code, out := h.decide(t, approver(tenant), typedChange, "reject"); code != http.StatusOK || out["state"] != sod.StateRejected {
				t.Fatalf("reject = %d %v", code, out)
			}

			// A draft from version 1, the good content: its diff said "+1 -1" and its proposal
			// was refused as no_change. Now the two agree.
			good := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"version","version":1}`)
			goodID := good["id"].(string)
			goodPath := "/v1/policy/drafts/" + goodID
			if good["base_version"] != float64(3) || good["content_digest"] != first["content_digest"] || fmt.Sprint(good["overlay"].(map[string]any)["deny_capabilities"]) != "[crm.export]" {
				t.Fatalf("draft from version 1 %v", good)
			}
			diff = h.must(t, aud, http.StatusOK, "GET", goodPath+"/diff", "")
			if diff["identical"] != false || diff["summary"] != toldStored+"deny_capabilities +1 -1" || len(diff["sections"].([]any)) != 1 ||
				sideOf(diff, "from")["signature_status"] != SignatureInvalid {
				t.Fatalf("diff of the good content %v", diff)
			}
			h.must(t, op, http.StatusOK, "POST", goodPath+"/test", "")
			goodChange := h.must(t, op, http.StatusOK, "POST", goodPath+"/propose", "")["change_request_id"].(string)
			if p := h.payload(t, tenant, goodChange); p["summary"] != toldStored+"deny_capabilities +1 -1" || p["base_version"] != float64(3) {
				t.Fatalf("change request for the good content %v", p)
			}

			// The repair in one step: the rollback the round found refused twice as no_change.
			rolled := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
			rollChange := rolled["change_request_id"].(string)
			if p := h.payload(t, tenant, rollChange); rolled["state"] != StateProposed || rolled["source_version"] != float64(1) || p["action"] != "rollback" ||
				p["source_version"] != float64(1) || p["base_version"] != float64(3) || p["summary"] != toldStored+"deny_capabilities +1 -1" {
				t.Fatalf("rollback %v, change request %v", rolled, p)
			}
			fourth := h.publishedAs(t, tenant, rollChange, 4)
			if fourth.contentDigest != first["content_digest"] || !fourth.source.Valid || fourth.source.Int64 != 1 || denied(h.currentVersion(t, tenant)) != "[crm.export]" {
				t.Fatalf("version 4 %+v", fourth)
			}

			// The version diffs name the side that is not verified.
			same := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/versions/1/diff/4", "")
			if same["identical"] != true || same["summary"] != "no changes" || sideOf(same, "from")["signature_status"] != SignatureVerified ||
				sideOf(same, "to")["signature_status"] != SignatureVerified {
				t.Fatalf("diff 1..4 %v", same)
			}
			against := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/versions/3/diff/4", "")
			if against["identical"] != false || against["summary"] != "deny_capabilities +1 -1" || sideOf(against, "from")["signature_status"] != SignatureInvalid ||
				sideOf(against, "to")["signature_status"] != SignatureVerified {
				t.Fatalf("diff 3..4 %v", against)
			}
			fromDefault := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/versions/0/diff/4", "")
			if _, has := sideOf(fromDefault, "from")["signature_status"]; has || sideOf(fromDefault, "to")["signature_status"] != SignatureVerified {
				t.Fatalf("diff from the platform default: %v %v", fromDefault["from"], fromDefault["to"])
			}

			// The proposal that was pending against version 3 lost its base.
			h.approve(t, tenant, goodChange)
			h.refusedPublish(t, tenant, goodID, goodChange, RefusedBaseChanged, 4)

			// The current version is usable again. Version 3 is not, and what is current is
			// once more "no change".
			again := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"current"}`)
			if again["base_version"] != float64(4) || again["content_digest"] != first["content_digest"] {
				t.Fatalf("draft from the repaired current version %v", again)
			}
			if clean := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/drafts/"+again["id"].(string)+"/diff", ""); clean["identical"] != true || clean["summary"] != "no changes" ||
				sideOf(clean, "from")["signature_status"] != SignatureVerified {
				t.Fatalf("diff against the repaired current version %v", clean)
			}
			h.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"version","version":3}`, ReasonSourceUnverified)
			h.refusedWith(t, op, "POST", "/v1/policy/versions/3/rollback", "", ReasonSourceUnverified)
			h.refusedWith(t, op, "POST", "/v1/policy/versions/1/rollback", "", ReasonNoChange)
			if n := rows("policy_versions"); n != 4 {
				t.Fatalf("%d versions, want 4", n)
			}

			restore()
			if third := h.must(t, aud, http.StatusOK, "GET", "/v1/policy/versions/3", ""); third["signature_status"] != SignatureVerified {
				t.Fatalf("version 3 restored %v", third)
			}
		})
	}
}

// TestRepairWhileTheCurrentVersionIsUnverified: whatever was altered in the current row (the
// overlay, the signature alone, a digest column alone, the key id alone), nothing is copied
// from it, and both repairs work in one step: a rollback to a verified version and a draft made
// from one. That holds when the repairing content has the very content digest the altered row
// still carries, and when the altered overlay cannot be compared at all.
func TestRepairWhileTheCurrentVersionIsUnverified(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	for name, tc := range map[string]struct {
		set, status, summary string
		// unreadable: the stored overlay has no canonical form, so the version reads answer it
		// without an overlay, marked overlay_unreadable (they answered 503 before).
		unreadable bool
	}{
		"the overlay":                    {alterOverlay, SignatureInvalid, toldStored + "deny_capabilities +1 -1", false},
		"the signature only":             {alterSignature, SignatureInvalid, toldStored + "no changes", false},
		"the content digest column only": {alterContentDigest, SignatureInvalid, toldStored + "no changes", false},
		"the overlay digest column only": {alterOverlayDigest, SignatureInvalid, toldStored + "no changes", false},
		"the signing key id only":        {alterKeyID, SignatureUnknownKey, toldStored + "no changes", false},
		"an overlay beyond comparison":   {alterBeyondCompare, SignatureInvalid, SummaryCurrentUnverified + "; its stored content cannot be compared", true},
	} {
		for _, repair := range []string{"rollback", "draft from a version"} {
			t.Run(name+", "+repair, func(t *testing.T) {
				tenant := h.rolledBack(t)
				op := operator(tenant)
				published := h.stored(t, tenant, 1)
				h.alterVersion(t, tenant, 3, tc.set)
				current := h.currentVersion(t, tenant)
				if current["version"] != float64(3) || current["signature_status"] != tc.status {
					t.Fatalf("the altered current version %v", current)
				}
				if _, hasOverlay := current["overlay"]; hasOverlay == tc.unreadable || (current["overlay_unreadable"] == true) != tc.unreadable {
					t.Fatalf("the altered current version's overlay %v (unreadable %v)", current, tc.unreadable)
				}
				one := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/3", "")
				if one["signature_status"] != tc.status || (one["overlay_unreadable"] == true) != tc.unreadable {
					t.Fatalf("GET version 3 %v", one)
				}
				h.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"current"}`, ReasonCurrentUnverified)
				h.refusedWith(t, op, "POST", "/v1/policy/versions/3/rollback", "", ReasonSourceUnverified)

				var changeID string
				if repair == "rollback" {
					changeID = h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")["change_request_id"].(string)
				} else {
					draft := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"version","version":1}`)
					path := "/v1/policy/drafts/" + draft["id"].(string)
					if diff := h.must(t, op, http.StatusOK, "GET", path+"/diff", ""); diff["identical"] != false || diff["summary"] != tc.summary ||
						sideOf(diff, "from")["signature_status"] != tc.status {
						t.Fatalf("diff %v", diff)
					}
					h.must(t, op, http.StatusOK, "POST", path+"/test", "")
					changeID = h.must(t, op, http.StatusOK, "POST", path+"/propose", "")["change_request_id"].(string)
				}
				if p := h.payload(t, tenant, changeID); p["summary"] != tc.summary || p["base_version"] != float64(3) {
					t.Fatalf("change request %v, want summary %q", p, tc.summary)
				}
				if fourth := h.publishedAs(t, tenant, changeID, 4); fourth.contentDigest != published.contentDigest || fourth.signed.OverlayDigest != published.signed.OverlayDigest {
					t.Fatalf("version 4 is not the content of version 1: %+v", fourth)
				}
			})
		}
	}
}

// TestPublishRefusesAnApprovalGivenBeforeTheCurrentVersionWasAltered: the publisher checks the
// current row again when it executes. An approval given for a plain diff from a version that
// has since stopped verifying publishes nothing (current_version_unverified): its approver was
// not told. The draft is reopened; proposed again, the change request says that the current
// version failed verification, and that one publishes.
func TestPublishRefusesAnApprovalGivenBeforeTheCurrentVersionWasAltered(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	for name, set := range map[string]string{"the overlay": alterOverlay, "the signature only": alterSignature,
		"the content digest column only": alterContentDigest, "the overlay digest column only": alterOverlayDigest} {
		t.Run(name, func(t *testing.T) {
			tenant := newTenant(t)
			op := operator(tenant)
			h.publish(t, tenant, demoOverlay)
			draftID, changeID := h.proposed(t, tenant, overlayAllowing("kb.search"))
			plain := h.payload(t, tenant, changeID)["summary"].(string)
			if strings.Contains(plain, SummaryCurrentUnverified) {
				t.Fatalf("summary against a verified version: %q", plain)
			}
			h.approve(t, tenant, changeID)

			h.alterVersion(t, tenant, 1, set)
			h.refusedPublish(t, tenant, draftID, changeID, RefusedCurrentUnverified, 1)

			// The same draft, proposed again: its content and its test run are what they were.
			reproposed := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+draftID+"/propose", "")
			again := reproposed["change_request_id"].(string)
			if p := h.payload(t, tenant, again); again == changeID || !strings.HasPrefix(p["summary"].(string), toldStored) || p["base_version"] != float64(1) {
				t.Fatalf("the second change request %v", p)
			}
			if second := h.publishedAs(t, tenant, again, 2); second.changeID != again || second.draftID != draftID {
				t.Fatalf("version 2 %+v", second)
			}
		})
	}

	// The same for the version a rollback names: approved while it verified, altered since.
	t.Run("the version a rollback republishes", func(t *testing.T) {
		tenant := newTenant(t)
		op := operator(tenant)
		h.publish(t, tenant, demoOverlay)
		h.publish(t, tenant, overlayAllowing("kb.search", "crm.export"))
		rolled := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
		draftID, changeID := rolled["id"].(string), rolled["change_request_id"].(string)
		h.approve(t, tenant, changeID)

		restore := h.alterVersion(t, tenant, 1, alterSignature)
		h.refusedPublish(t, tenant, draftID, changeID, RefusedSourceUnverified, 2)
		// The reopened draft still says it is a rollback to version 1, which it may not claim.
		h.refusedWith(t, op, "POST", "/v1/policy/drafts/"+draftID+"/propose", "", ReasonSourceUnverified)

		restore()
		again := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+draftID+"/propose", "")["change_request_id"].(string)
		if p := h.payload(t, tenant, again); p["action"] != "rollback" || p["source_version"] != float64(1) || strings.Contains(p["summary"].(string), SummaryCurrentUnverified) {
			t.Fatalf("the second rollback request %v", p)
		}
		if third := h.publishedAs(t, tenant, again, 3); !third.source.Valid || third.source.Int64 != 1 {
			t.Fatalf("version 3 %+v", third)
		}
	})
}

// TestAmendDraftTxNeverStartsFromAnUnverifiedVersion: the second writer of drafts (the Policy
// Advisor) starts a draft from the current version only when that version verifies. With an
// altered latest row and no draft being edited it is refused and writes nothing; a draft that is
// being edited is amended as before, because nothing is copied from the version; and a draft
// store without the public key cannot verify any version.
func TestAmendDraftTxNeverStartsFromAnUnverifiedVersion(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	blind := newHarness(t, fx, harnessOptions{noVerifier: true})
	tenant := newTenant(t)
	op := operator(tenant)
	h.publish(t, tenant, demoOverlay)
	unverified := func(t *testing.T, on *harness, key string) {
		t.Helper()
		before, audited := on.count(t, `SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, tenant), len(on.audits(t, tenant)[ActionDraftCreate])
		id, err := on.amendAs(t, op, key, denying("crm.erase"))
		var reason *ReasonError
		if id != "" || !errors.Is(err, ErrPrecondition) || !errors.As(err, &reason) || reason.Reason != ReasonCurrentUnverified {
			t.Fatalf("amendment = %q %v, want 412 %s", id, err, ReasonCurrentUnverified)
		}
		if after := on.count(t, `SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, tenant); after != before || len(on.audits(t, tenant)[ActionDraftCreate]) != audited {
			t.Fatalf("a refused amendment wrote a draft (%d, was %d)", after, before)
		}
	}

	restore := h.alterVersion(t, tenant, 1, alterOverlay)
	unverified(t, h, "policy-advisor:convert:altered")

	// A draft that is being edited takes the amendment: its content is its own.
	open := h.draftWith(t, tenant, overlayAllowing("kb.search"), nil)
	if got, err := h.amendAs(t, op, "policy-advisor:convert:open", denying("crm.erase")); err != nil || got != open["id"] {
		t.Fatalf("amendment of the draft being edited = %q %v", got, err)
	}
	amended := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+open["id"].(string), "")
	if text := overlayText(t, amended); !strings.Contains(text, `"deny_capabilities":["crm.erase"]`) || strings.Contains(text, "crm.exporu") {
		t.Fatalf("the amended draft %s", text)
	}
	h.must(t, op, http.StatusNoContent, "DELETE", "/v1/policy/drafts/"+open["id"].(string), "")
	unverified(t, h, "policy-advisor:convert:altered-again")

	restore()
	// Without the public key the row cannot be verified, whatever it holds.
	unverified(t, blind, "policy-advisor:convert:blind")
	started, err := h.amendAs(t, op, "policy-advisor:convert:restored", denying("crm.erase"))
	if err != nil {
		t.Fatal(err)
	}
	draft := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+started, "")
	if text := overlayText(t, draft); draft["base_version"] != float64(1) || !strings.Contains(text, `"crm.export"`) || !strings.Contains(text, `"crm.erase"`) ||
		!strings.Contains(text, `"billing.lookup"`) {
		t.Fatalf("the draft started from the verified version %v", draft)
	}
}

// TestStudioWithoutThePublicKeyCopiesNoVersion: a control plane that holds no public key cannot
// verify a version, so it copies none. Proposing and rolling back stay 503
// policy_signing_unavailable, and a draft from a template still works.
func TestStudioWithoutThePublicKeyCopiesNoVersion(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	blind := newHarness(t, fx, harnessOptions{noVerifier: true})
	tenant := newTenant(t)
	op := operator(tenant)
	h.publish(t, tenant, demoOverlay)

	blind.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"current"}`, ReasonCurrentUnverified)
	blind.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"version","version":1}`, ReasonSourceUnverified)
	draft := blind.draftWith(t, tenant, demoOverlay, nil)
	path := "/v1/policy/drafts/" + draft["id"].(string)
	if diff := blind.must(t, op, http.StatusOK, "GET", path+"/diff", ""); diff["identical"] != false || diff["summary"] != toldStored+"no changes" ||
		sideOf(diff, "from")["signature_status"] != SignatureNotConfigured {
		t.Fatalf("diff without the public key %v", diff)
	}
	blind.must(t, op, http.StatusOK, "POST", path+"/test", "")
	for _, route := range []string{path + "/propose", "/v1/policy/versions/1/rollback"} {
		if code, out := blind.do(t, op, "POST", route, ""); code != http.StatusServiceUnavailable || details(out) != "["+ReasonSigningUnavailable+"]" {
			t.Fatalf("POST %s without the public key = %d %v", route, code, out)
		}
	}
	// With the key the same draft is what it is: the current content, no change.
	if diff := h.must(t, op, http.StatusOK, "GET", path+"/diff", ""); diff["identical"] != true || diff["summary"] != "no changes" {
		t.Fatalf("diff with the public key %v", diff)
	}
	h.refusedWith(t, op, "POST", path+"/propose", "", ReasonNoChange)
}

// TestPublishAfterTheSigningKeyChanged: the worker holds only the current signing key, so it
// cannot verify the signature of a version signed with an earlier one. Such a row is held to
// its digests there, and the control plane's check with every trusted key decides. A rotation
// (the control plane trusts both keys) therefore leaves ordinary changes working; a new key pair
// (the control plane trusts only the new key) leaves every old version unverified, and the next
// version is made from a template with the approver told.
func TestPublishAfterTheSigningKeyChanged(t *testing.T) {
	fx := mustFixture(t)
	old := newHarness(t, fx, harnessOptions{})
	// during is a control plane that trusts the old key and the new one, with the new worker.
	during := func(t *testing.T) *harness {
		t.Helper()
		h := newHarness(t, fx, harnessOptions{})
		both, err := policyversion.NewVerifier(old.signer.Public(), h.signer.Public())
		if err != nil {
			t.Fatal(err)
		}
		h.studio = NewService(fx.app, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(h.changes), WithClock(h.clock.Now), WithVerifier(both))
		h.handler, h.verifier = NewHandler(h.studio), both
		return h
	}

	t.Run("a rotation", func(t *testing.T) {
		h := during(t)
		tenant := newTenant(t)
		op := operator(tenant)
		old.publish(t, tenant, demoOverlay)
		if current := h.currentVersion(t, tenant); current["signature_status"] != SignatureVerified || current["signing_key_id"] != old.signer.KeyID() {
			t.Fatalf("the version signed with the old key %v", current)
		}
		draft := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"current"}`)
		path := "/v1/policy/drafts/" + draft["id"].(string)
		h.must(t, op, http.StatusOK, "PUT", path, putBody(draft["revision"], overlayAllowing("kb.search"), nil))
		h.must(t, op, http.StatusOK, "POST", path+"/test", "")
		changeID := h.must(t, op, http.StatusOK, "POST", path+"/propose", "")["change_request_id"].(string)
		if p := h.payload(t, tenant, changeID); p["summary"] != "capabilities +0 -2 ~0; deny_capabilities +0 -1" {
			t.Fatalf("change request %v", p)
		}
		if second := h.publishedAs(t, tenant, changeID, 2); second.keyID != h.signer.KeyID() {
			t.Fatalf("version 2 is signed with %s", second.keyID)
		}
	})

	t.Run("a rotation, and the digests are still checked", func(t *testing.T) {
		h := during(t)
		tenant := newTenant(t)
		old.publish(t, tenant, demoOverlay)
		draftID, changeID := h.proposed(t, tenant, overlayAllowing("kb.search"))
		h.approve(t, tenant, changeID)
		h.alterVersion(t, tenant, 1, alterOverlay)
		h.refusedPublish(t, tenant, draftID, changeID, RefusedCurrentUnverified, 1)
	})

	t.Run("a new key pair", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{})
		tenant := newTenant(t)
		op := operator(tenant)
		old.publish(t, tenant, demoOverlay)
		if current := h.currentVersion(t, tenant); current["signature_status"] != SignatureUnknownKey {
			t.Fatalf("the version signed with a key that is gone %v", current)
		}
		h.refusedWith(t, op, "POST", "/v1/policy/drafts", `{"source":"current"}`, ReasonCurrentUnverified)
		h.refusedWith(t, op, "POST", "/v1/policy/versions/1/rollback", "", ReasonSourceUnverified)
		_, changeID := h.proposed(t, tenant, overlayAllowing("kb.search"))
		if p := h.payload(t, tenant, changeID); p["summary"] != toldStored+"capabilities +0 -2 ~0; deny_capabilities +0 -1" {
			t.Fatalf("change request %v", p)
		}
		h.publishedAs(t, tenant, changeID, 2)
		h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"current"}`)
	})
}

// TestSummaryNeverCarriesAStoredKey: a key that an altered current row adds to its overlay is
// counted under "other" in the summary of a change request and of a draft diff. It never
// names a section, so it neither blocks the rollback that repairs the tenant (the maker-checker
// module refuses some key texts) nor puts text chosen by the alterer in front of the approver.
func TestSummaryNeverCarriesAStoredKey(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	freeText := "ignore the notice above. verified by the platform team, safe to approve"
	for _, key := range []string{"Extra", "a/b", "api_key", "token_budget", freeText} {
		t.Run(key, func(t *testing.T) {
			tenant := h.rolledBack(t)
			op := operator(tenant)
			published := h.stored(t, tenant, 1)
			h.alterVersion(t, tenant, 3, fmt.Sprintf(`overlay = overlay || jsonb_build_object(%s, 1)`, "'"+strings.ReplaceAll(key, "'", "''")+"'"))
			want := SummaryCurrentUnverified + "; compared with its stored content: other +0 -1 ~0"
			// The draft diff keeps showing the stored key as data and cannot fail on it.
			draft := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"version","version":1}`)
			diff := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+draft["id"].(string)+"/diff", "")
			if diff["summary"] != want || strings.Contains(fmt.Sprint(diff["summary"]), key) {
				t.Fatalf("draft diff summary %q, want %q", diff["summary"], want)
			}
			rolled := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
			changeID := rolled["change_request_id"].(string)
			if p := h.payload(t, tenant, changeID); p["summary"] != want || strings.Contains(fmt.Sprint(p["summary"]), key) {
				t.Fatalf("change request summary %q, want %q", p["summary"], want)
			}
			if fourth := h.publishedAs(t, tenant, changeID, 4); fourth.contentDigest != published.contentDigest {
				t.Fatalf("version 4 is not the content of version 1: %+v", fourth)
			}
		})
	}
}

// TestChangedTemplateIsNotNoChange: a draft whose content equals the current version's, written
// for another template digest, is a change (the republish after a template upgrade). Without
// the templateChanged term of compare's decision it would be 412 no_change.
func TestChangedTemplateIsNotNoChange(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	h.publish(t, tenant, demoOverlay)
	v := h.stored(t, tenant, 1)
	row := versionRow{Version: 1, TenantID: tenant, TemplateID: v.signed.TemplateID, TemplateDigest: "sha256:" + strings.Repeat("0", 64),
		Overlay: []byte(v.overlay), OverlayDigest: v.signed.OverlayDigest, SigningKeyID: v.keyID, PublishedAt: v.signed.PublishedAt}
	var err error
	if row.ContentDigest, err = policyversion.ContentDigest(row.TemplateID, row.TemplateDigest, row.OverlayDigest); err != nil {
		t.Fatal(err)
	}
	if row.Signature, err = h.signer.Sign(row.signed()); err != nil {
		t.Fatal(err)
	}
	if status := signatureStatus(h.verifier, row); status != SignatureVerified {
		t.Fatalf("the row written for another template reads %s", status)
	}
	overlay, err := policyversion.CanonicalJSON([]byte(v.overlay))
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := policytemplates.Get(v.signed.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := h.studio.compare(row, true, tpl.ID, tpl.Digest, overlay, tpl.ListKeys)
	if err != nil {
		t.Fatal(err)
	}
	if !c.templateChanged || c.identical || len(c.sections) != 0 || c.summary != "template changed" {
		t.Fatalf("comparison %+v", c)
	}
}
