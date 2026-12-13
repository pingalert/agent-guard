package taint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"
)

// evalsSent counts the EVAL commands a fake listener received.
func evalsSent(f *fakeValkey) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.commands {
		if c[0] == "EVAL" {
			n++
		}
	}
	return n
}

// lastEval is the last EVAL command a fake listener received.
func lastEval(t *testing.T, f *fakeValkey) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.commands) - 1; i >= 0; i-- {
		if f.commands[i][0] == "EVAL" {
			return f.commands[i]
		}
	}
	t.Fatal("no EVAL sent")
	return nil
}

func manyLabels(n int) []Label {
	out := make([]Label, n)
	for i := range out {
		out[i] = Label(fmt.Sprintf("l%03d", i))
	}
	return out
}

// TestValkeyRunStoreRestoreFailsClosed: Stage and Arm validate before any command, so nothing
// unclassified, malformed or beyond the key's member bound reaches Valkey; at the bound (126 members) the
// stage is sent whole. Script errors map to their domain errors (TAINT_FULL to ErrInvalidTaint), any other
// answer or a closed connection is ErrRunStoreUnavailable, and a valid Stage sends the canonical members and
// never the started marker.
func TestValkeyRunStoreRestoreFailsClosed(t *testing.T) {
	ctx := context.Background()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	valid, err := NewTaint([]string{"secret", "internal"}, []string{"pii", "finance"})
	if err != nil {
		t.Fatal(err)
	}

	// Invalid input: nothing is sent.
	silent := startFakeValkey(t, "+OK\r\n")
	ss, err := NewValkeyRunStore(silent.ln.Addr().String(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	expired := Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)}
	overBound := Taint{Classes: []Classification{Internal}, Labels: manyLabels(126)}
	for name, stage := range map[string]func() error{
		"invalid tenant":     func() error { return ss.Stage(ctx, "not-a-tenant", run, valid) },
		"invalid run":        func() error { return ss.Stage(ctx, tenantA, Run{ID: "run-1", LeaseUntil: run.LeaseUntil}, valid) },
		"expired lease":      func() error { return ss.Stage(ctx, tenantA, expired, valid) },
		"no level":           func() error { return ss.Stage(ctx, tenantA, run, Taint{Labels: []Label{"pii"}}) },
		"127 members":        func() error { return ss.Stage(ctx, tenantA, run, overBound) },
		"arm invalid tenant": func() error { return ss.Arm(ctx, "not-a-tenant", run) },
		"arm invalid run":    func() error { return ss.Arm(ctx, tenantA, Run{ID: "run-1", LeaseUntil: run.LeaseUntil}) },
		"arm expired lease":  func() error { return ss.Arm(ctx, tenantA, expired) },
		"malformed label": func() error {
			return ss.Stage(ctx, tenantA, run, Taint{Classes: []Classification{Internal}, Labels: []Label{"Bad_Label"}})
		},
		"secret-word label": func() error {
			return ss.Stage(ctx, tenantA, run, Taint{Classes: []Classification{Internal}, Labels: []Label{"my-token"}})
		},
		"unknown level": func() error { return ss.Stage(ctx, tenantA, run, Taint{Classes: []Classification{"restricted"}}) },
		"arm uppercase run id": func() error {
			return ss.Arm(ctx, tenantA, Run{ID: "01999999-0000-7000-8000-0000000000E1", LeaseUntil: run.LeaseUntil})
		},
	} {
		if err := stage(); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: %v, want ErrInvalidTaint", name, err)
		}
	}
	if n := evalsSent(silent); n != 0 {
		t.Fatalf("invalid input reached the store: %d EVALs", n)
	}

	// At the bound: one level and 125 labels (126 members) are sent whole.
	atBound := Taint{Classes: []Classification{Internal}, Labels: manyLabels(125)}
	if err = ss.Stage(ctx, tenantA, run, atBound); err != nil {
		t.Fatalf("stage of 126 members: %v", err)
	}
	cmd := lastEval(t, silent)
	if cmd[1] != stageScript || len(cmd) != 6+126 || cmd[6] != "c:internal" || cmd[7] != "l:l000" || cmd[len(cmd)-1] != "l:l124" {
		t.Fatalf("stage at the bound sent %d arguments (%q ... %q), want 6 + 126 members", len(cmd), cmd[:min(len(cmd), 8)], cmd[len(cmd)-1])
	}

	// A valid stage: EVAL stageScript 1 key owner ttl, then the levels and the labels in canonical order.
	f := startFakeValkey(t, "+OK\r\n")
	store, _ := NewValkeyRunStore(f.ln.Addr().String(), "pw")
	if err = store.Stage(ctx, tenantA, run, valid); err != nil {
		t.Fatal(err)
	}
	cmd = lastEval(t, f)
	if !slices.Equal(cmd[:5], []string{"EVAL", stageScript, "1", RunKey(runA), "o:" + tenantA}) ||
		!slices.Equal(cmd[6:], []string{"c:internal", "c:secret", "l:finance", "l:pii"}) {
		t.Fatalf("stage command %q", cmd)
	}
	if slices.Contains(cmd, "s:started") {
		t.Fatalf("stage sent the started marker: %q", cmd)
	}
	ttl, _ := strconv.ParseInt(cmd[5], 10, 64)
	if lo := (time.Minute + RunTaintGrace - 5*time.Second).Milliseconds(); ttl < lo || ttl > (time.Minute+RunTaintGrace).Milliseconds() {
		t.Fatalf("stage ttl %dms is not lease remaining plus grace", ttl)
	}
	if err = store.Arm(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	if cmd = lastEval(t, f); len(cmd) != 6 || !slices.Equal(cmd[:5], []string{"EVAL", armScript, "1", RunKey(runA), "o:" + tenantA}) {
		t.Fatalf("arm command %q", cmd)
	}

	// Replies.
	for name, c := range map[string]struct {
		reply string
		want  error
	}{
		"foreign owner": {"-TAINT_OWNER run owned by another tenant\r\n", ErrRunTenantMismatch},
		"lost":          {"-TAINT_LOST run taint key missing\r\n", ErrRunTaintLost},
		"full":          {"-TAINT_FULL run taint key would exceed its member bound\r\n", ErrInvalidTaint},
		"other error":   {"-ERR boom\r\n", ErrRunStoreUnavailable},
		"bulk":          {"$2\r\nOK\r\n", ErrRunStoreUnavailable},
		"array":         {bulkArray("OK"), ErrRunStoreUnavailable},
		"other status":  {"+QUEUED\r\n", ErrRunStoreUnavailable},
	} {
		fb := startFakeValkey(t, c.reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if err := s.Stage(ctx, tenantA, run, valid); !errors.Is(err, c.want) {
			t.Fatalf("stage %s: %v, want %v", name, err, c.want)
		}
		if name == "full" {
			continue // only the stage script answers TAINT_FULL
		}
		if err := s.Arm(ctx, tenantA, run); !errors.Is(err, c.want) {
			t.Fatalf("arm %s: %v, want %v", name, err, c.want)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	down, _ := NewValkeyRunStore(closed, "pw")
	if err := down.Stage(ctx, tenantA, run, valid); !errors.Is(err, ErrRunStoreUnavailable) {
		t.Fatalf("stage on a closed port: %v", err)
	}
	if err := down.Arm(ctx, tenantA, run); !errors.Is(err, ErrRunStoreUnavailable) {
		t.Fatalf("arm on a closed port: %v", err)
	}
}
