//go:build integration

package qualification

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPublicClientRejectsStaleUnverifiableRevokedOrFingerprintMismatchWithoutDEPTables is the
// plan's integration selector. It proves both halves of the requirement:
//
//  1. without DEP tables: the client's whole transitive dependency graph (go list -deps) holds no
//     SQL package, no Postgres driver and no module or exec internals, so no code path can read a
//     DEP table; evidence reaches it only over public HTTP (every Verify below is exactly one GET
//     of /v1/qualifications/{id}/attestation);
//  2. rejection: over that HTTP surface, stale (superseded, or older than MaxAge), unverifiable
//     (bad signature, unknown key, foreign tenant), revoked (attestation or key) and
//     fingerprint-mismatched evidence is refused, each as its own ErrNotCurrent cause, while the
//     same evidence verifies when nothing is wrong.
//
// The real-DEP end-to-end proof (DEP writes and revokes through Postgres; this client verifies
// over the mounted HTTP handler) is internal/modules/dataeval/qualification
// TestAttestedQualificationVerifiesThroughPublicClient.
func TestPublicClientRejectsStaleUnverifiableRevokedOrFingerprintMismatchWithoutDEPTables(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/pingalert/agent-guard/internal/shared/qualification").CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 20 {
		t.Fatalf("dependency list too short to be real: %d entries", len(deps))
	}
	sawHTTP := false
	for _, dep := range deps {
		if forbiddenImport(dep) {
			t.Fatalf("public client transitively imports %s: it could reach DEP tables", dep)
		}
		sawHTTP = sawHTTP || dep == "net/http"
	}
	if !sawHTTP {
		t.Fatal("public client does not depend on net/http")
	}

	key, next := testSeed("integration"), testSeed("integration-next")
	ring := testRing(t, []keyStatus{{key, KeyActive}})
	srv := newEvidenceServer(t, key)
	client := newTestClient(t, srv, ring)
	st := baseStatement(t)
	want := expectationFor(st)

	type row struct {
		name   string
		body   []byte
		client *Client
		want   Expectation
		err    error
	}
	valid := srv.response(t, st, true, false)
	otherSigner := newEvidenceServer(t, next)
	aged := newTestClient(t, srv, ring)
	aged.maxAge = time.Hour
	aged.now = func() time.Time { return st.Envelope.IssuedAt.Add(2 * time.Hour) }
	revokedKey := newTestClient(t, srv, testRing(t, []keyStatus{{key, KeyRevoked}, {next, KeyActive}}))
	mismatch := want
	mismatch.Fingerprint = digest("another-subject")
	foreign := want
	foreign.TenantID = otherTenant
	rows := []row{
		{name: "valid", body: valid, client: client, want: want},
		{name: "stale: superseded", body: srv.response(t, st, false, false), client: client, want: want, err: ErrStale},
		{name: "stale: older than MaxAge", body: valid, client: aged, want: want, err: ErrStale},
		{name: "unverifiable: signature", body: []byte(strings.Replace(string(valid), `"signature":"`, `"signature":"ff`, 1)), client: client, want: want, err: ErrUnverifiable},
		{name: "unverifiable: unknown key", body: otherSigner.response(t, st, true, false), client: client, want: want, err: ErrUnverifiable},
		{name: "unverifiable: foreign tenant", body: valid, client: client, want: foreign, err: ErrUnverifiable},
		{name: "revoked: attestation", body: srv.response(t, st, true, true), client: client, want: want, err: ErrRevoked},
		{name: "revoked: key", body: valid, client: revokedKey, want: want, err: ErrRevoked},
		{name: "fingerprint mismatch", body: valid, client: client, want: mismatch, err: ErrFingerprintMismatch},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			srv.set(qualificationA, http.StatusOK, r.body)
			before := srv.hits()
			ev, err := r.client.Verify(context.Background(), qualificationA, r.want)
			if srv.hits()-before != 1 || srv.lastPath() != "/v1/qualifications/"+qualificationA+"/attestation" {
				t.Fatalf("evidence was not read through exactly one public GET (%d requests, %s)", srv.hits()-before, srv.lastPath())
			}
			if r.err == nil {
				if err != nil || ev.State != StateQualified || ev.Envelope.Fingerprint != st.Envelope.Fingerprint {
					t.Fatalf("valid evidence rejected: %+v %v", ev, err)
				}
				return
			}
			if !errors.Is(err, r.err) || !errors.Is(err, ErrNotCurrent) {
				t.Fatalf("= %v, want %v", err, r.err)
			}
			for _, other := range []error{ErrStale, ErrUnverifiable, ErrRevoked, ErrFingerprintMismatch, ErrExpired, ErrMissing, ErrScopeMismatch} {
				if other != r.err && errors.Is(err, other) {
					t.Fatalf("%v also classified as %v", err, other)
				}
			}
		})
	}
	// The events path: a qualified event without attestation_ref is refused before any request.
	ev := qualifiedEvent(st)
	delete(ev.Data.Fields, "attestation_ref")
	before := srv.hits()
	if _, err := client.VerifyEvent(context.Background(), ev, want); !errors.Is(err, ErrMissing) || srv.hits() != before {
		t.Fatalf("event without attestation_ref = %v after %d requests", err, srv.hits()-before)
	}
}
