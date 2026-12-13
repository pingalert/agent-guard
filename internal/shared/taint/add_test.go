package taint

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"testing"
)

// TestValkeyRunStoreAddKeepsTTL: Add sends addScript with the run key, the owner member and the
// members to join, and nothing else (no TTL argument); the script only checks, adds and reads, so it never
// extends, shortens or recreates a key. Every reply Get refuses, Add refuses the same way; an invalid id or a
// taint without a level sends nothing.
func TestValkeyRunStoreAddKeepsTTL(t *testing.T) {
	ctx := context.Background()
	add, err := NewTaint([]string{"secret"}, []string{"pii", "untrusted-input"})
	if err != nil {
		t.Fatal(err)
	}
	f := startFakeValkey(t, bulkArray("o:"+tenantA, "s:started", "c:internal", "c:secret", "l:pii", "l:untrusted-input"))
	store, err := NewValkeyRunStore(f.ln.Addr().String(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	var _ RunMerger = store
	got, err := store.Add(ctx, tenantA, runA, add)
	if err != nil || !slices.Equal(got.Classes, []Classification{Internal, Secret}) || !slices.Equal(got.Labels, []Label{PII, "untrusted-input"}) {
		t.Fatalf("Add = %+v %v", got, err)
	}
	f.mu.Lock()
	cmds := f.commands
	f.mu.Unlock()
	want := []string{"EVAL", addScript, "1", RunKey(runA), "o:" + tenantA, "c:secret", "l:pii", "l:untrusted-input"}
	if len(cmds) != 2 || !slices.Equal(cmds[0], []string{"AUTH", "pw"}) || !slices.Equal(cmds[1], want) {
		t.Fatalf("commands %q: want AUTH then EVAL addScript 1 key owner members (no TTL)", cmds)
	}

	for name, c := range map[string]struct {
		reply string
		want  error
	}{
		"lost key":      {"-TAINT_LOST run taint key missing\r\n", ErrRunTaintLost},
		"not started":   {"-TAINT_LOST run not started\r\n", ErrRunTaintLost},
		"foreign owner": {"-TAINT_OWNER run owned by another tenant\r\n", ErrRunTenantMismatch},
		"second owner":  {bulkArray("o:"+tenantA, "o:"+tenantB, "s:started", "c:secret"), ErrRunTenantMismatch},
		"no level":      {bulkArray("o:"+tenantA, "s:started"), ErrInvalidTaint},
		"forged level":  {bulkArray("o:"+tenantA, "s:started", "c:restricted"), ErrInvalidTaint},
		"other error":   {"-ERR boom\r\n", ErrRunStoreUnavailable},
		"integer":       {":7\r\n", ErrRunStoreUnavailable},
		"nil array":     {"*-1\r\n", ErrRunStoreUnavailable},
	} {
		fb := startFakeValkey(t, c.reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if got, err := s.Add(ctx, tenantA, runA, add); !errors.Is(err, c.want) {
			t.Fatalf("%s: %+v %v, want %v", name, got, err, c.want)
		}
	}

	silent := startFakeValkey(t, bulkArray("o:"+tenantA, "s:started", "c:secret"))
	ss, _ := NewValkeyRunStore(silent.ln.Addr().String(), "pw")
	for name, call := range map[string]func() error{
		"invalid tenant": func() error { _, err := ss.Add(ctx, "not-a-tenant", runA, add); return err },
		"invalid run":    func() error { _, err := ss.Add(ctx, tenantA, "not-a-run", add); return err },
		"no level":       func() error { _, err := ss.Add(ctx, tenantA, runA, Taint{Labels: []Label{PII}}); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: %v, want ErrInvalidTaint", name, err)
		}
	}
	silent.mu.Lock()
	sent := len(silent.commands)
	silent.mu.Unlock()
	if sent != 0 {
		t.Fatalf("an invalid call reached the store: %d commands", sent)
	}

	// An allowlist: the script checks, adds and reads; it never sets a TTL or writes another kind of key.
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`redis\.call\('([A-Za-z]+)'`).FindAllStringSubmatch(addScript, -1) {
		switch m[1] {
		case "EXISTS", "SISMEMBER", "SADD", "SMEMBERS":
			seen[m[1]] = true
		default:
			t.Fatalf("addScript sends %s, want only EXISTS, SISMEMBER, SADD and SMEMBERS", m[1])
		}
	}
	if len(seen) != 4 {
		t.Fatalf("addScript sends %v, want all of EXISTS, SISMEMBER, SADD and SMEMBERS", seen)
	}
}
