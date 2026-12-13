//go:build integration

package toolgw

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// valkeyRaw sends one command after AUTH over its own TCP connection and returns the reply: an
// integer or simple string as one element, an array of bulk strings as its elements.
func valkeyRaw(t *testing.T, addr, password string, args ...string) []string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var b strings.Builder
	for _, cmd := range [][]string{{"AUTH", password}, args} {
		fmt.Fprintf(&b, "*%d\r\n", len(cmd))
		for _, arg := range cmd {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(arg), arg)
		}
	}
	if _, err = io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	line := func() string {
		s, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(s, "\r\n")
	}
	if auth := line(); auth != "+OK" {
		t.Fatal("valkey AUTH refused")
	}
	head := line()
	switch head[0] {
	case ':', '+':
		return []string{head[1:]}
	case '*':
		n, err := strconv.Atoi(head[1:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, n)
		for i := 0; i < n; i++ {
			size, err := strconv.Atoi(line()[1:])
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, size+2)
			if _, err = io.ReadFull(r, buf); err != nil {
				t.Fatal(err)
			}
			out = append(out, string(buf[:size]))
		}
		slices.Sort(out)
		return out
	}
	t.Fatalf("unexpected reply %q", head)
	return nil
}

// TestRunTaintStageOnValkey: the stage and the read-only getScript on Valkey
// 9.1.2. A started run's taint is joined into the call; a run never started is run_taint_lost; a
// run another tenant owns is recorded the same, lends nothing and is left exactly as it was; a
// started run nothing was merged into is the empty taint; an unreachable store is 503 with no row;
// Get adds nothing; the owner check runs before the started-marker check.
func TestRunTaintStageOnValkey(t *testing.T) {
	ctx := context.Background()
	addr, password := startValkey(t)
	store, err := taint.NewValkeyRunStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	newRun := func() taint.Run {
		id, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		return taint.Run{ID: id, LeaseUntil: time.Now().Add(time.Minute)}
	}
	r1, r2, r3, r4, r5 := newRun(), newRun(), newRun(), newRun(), newRun()
	confidentialPII, err := taint.NewTaint([]string{"confidential"}, []string{"pii"})
	if err != nil {
		t.Fatal(err)
	}
	secretPII, err := taint.NewTaint([]string{"secret"}, []string{"pii"})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Start(ctx, tenantA, r1); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Merge(ctx, tenantA, r1, confidentialPII); err != nil {
		t.Fatal(err)
	}

	installRunTaintForTest(t, RunTaintHook{Reader: store})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)
	count := runTaintCounts(t)
	call := func(key, run string, labels map[string]any) map[string]any {
		all := map[string]any{AgentRunLabel: run}
		for k, v := range labels {
			all[k] = v
		}
		return runTaintCall(key, all, true)
	}

	// 1. A started run with taint: joined into the call, and the read leaves the key's TTL alone.
	key1 := taint.RunKey(r1.ID)
	pttl1Before, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key1)[0], 10, 64)
	if rec := post(t, h.gw, call("rt-it-1", r1.ID, nil)); rec.Code != 200 {
		t.Fatalf("started run = %d %s", rec.Code, rec.Body.String())
	}
	pttl1After, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key1)[0], 10, 64)
	if pttl1After == -1 || pttl1After > pttl1Before {
		t.Fatalf("R1 PTTL before %d, after %d: the Get changed the key's expiry", pttl1Before, pttl1After)
	}
	got := lastRecord(t, h)
	if !slices.Equal(got.TaintLabels, []string{"pii"}) || !slices.Contains(storedInput(t, got).Classification, "confidential") {
		t.Fatalf("row taint %v, input classification %v", got.TaintLabels, storedInput(t, got).Classification)
	}

	// 2. A run never started: lost (not another tenant's).
	lost, mismatch := count(runTaintLost), count(runTaintTenantMismatch)
	assertErrorV1(t, post(t, h.gw, call("rt-it-2", r2.ID, nil)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	got = lastRecord(t, h)
	if got.Reason != ReasonRunTaintLost || got.Decision.Stage != "run_taint" {
		t.Fatalf("never started: row %s at %s", got.Reason, got.Decision.Stage)
	}
	if dl, dm := count(runTaintLost)-lost, count(runTaintTenantMismatch)-mismatch; dl != 1 || dm != 0 {
		t.Fatalf("never started: lost +%v tenant_mismatch +%v, want +1 +0", dl, dm)
	}

	// 3. Another tenant's run with taint: recorded lost, nothing lent, the key untouched.
	if err = store.Start(ctx, tenantB, r3); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Merge(ctx, tenantB, r3, secretPII); err != nil {
		t.Fatal(err)
	}
	key := taint.RunKey(r3.ID)
	members := valkeyRaw(t, addr, password, "SMEMBERS", key)
	pttl, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key)[0], 10, 64)
	lost, mismatch = count(runTaintLost), count(runTaintTenantMismatch)
	assertErrorV1(t, post(t, h.gw, call("rt-it-3", r3.ID, map[string]any{"taint": "extra"})), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	got = lastRecord(t, h)
	if got.Reason != ReasonRunTaintLost || got.Decision.Stage != "run_taint" || len(got.Decision.Input) != 0 || !slices.Equal(got.TaintLabels, []string{"extra"}) {
		t.Fatalf("foreign run: row %s at %s, input %q, taint %v", got.Reason, got.Decision.Stage, got.Decision.Input, got.TaintLabels)
	}
	if dl, dm := count(runTaintLost)-lost, count(runTaintTenantMismatch)-mismatch; dl != 0 || dm != 1 {
		t.Fatalf("foreign run: lost +%v tenant_mismatch +%v, want +0 +1", dl, dm)
	}
	if after := valkeyRaw(t, addr, password, "SMEMBERS", key); !slices.Equal(after, members) {
		t.Fatalf("foreign run members changed: %v -> %v", members, after)
	}
	if after, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key)[0], 10, 64); after > pttl || after <= pttl-1000 {
		t.Fatalf("foreign run PTTL %d -> %d: extended or reset", pttl, after)
	}

	// 4. A started run nothing was merged into: the empty taint.
	if err = store.Start(ctx, tenantA, r4); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, h.gw, call("rt-it-4", r4.ID, nil)); rec.Code != 200 {
		t.Fatalf("clean started run = %d %s", rec.Code, rec.Body.String())
	}
	if got = lastRecord(t, h); len(got.TaintLabels) != 0 {
		t.Fatalf("clean run row taint %v", got.TaintLabels)
	}

	// 5. An unreachable store: 503, no row.
	down, err := taint.NewValkeyRunStore("127.0.0.1:1", password)
	if err != nil {
		t.Fatal(err)
	}
	installRunTaintForTest(t, RunTaintHook{Reader: down})
	rows := len(recordsOf(h))
	assertErrorV1(t, post(t, h.gw, call("rt-it-5", r1.ID, nil)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if len(recordsOf(h)) != rows {
		t.Fatal("an unreachable store wrote a row")
	}

	// 6. Get added nothing to R1.
	internal, err := taint.NewTaint([]string{"internal"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := store.Merge(ctx, tenantA, r1, internal)
	if err != nil || !slices.Equal(joined.Classes, []taint.Classification{taint.Internal, taint.Confidential}) || !slices.Equal(joined.Labels, []taint.Label{taint.PII}) {
		t.Fatalf("R1 after the calls = %+v %v", joined, err)
	}

	// 7. The owner check runs before the started-marker check.
	if err = store.Start(ctx, tenantB, r5); err != nil {
		t.Fatal(err)
	}
	if removed := valkeyRaw(t, addr, password, "SREM", taint.RunKey(r5.ID), "s:started"); !slices.Equal(removed, []string{"1"}) {
		t.Fatalf("SREM = %v", removed)
	}
	if _, err = store.Get(ctx, tenantA, r5.ID); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("foreign run without its marker = %v, want ErrRunTenantMismatch", err)
	}
}
