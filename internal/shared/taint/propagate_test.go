package taint

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

const (
	tenantA = "01999999-0000-7000-8000-000000000001"
	tenantB = "01999999-0000-7000-8000-000000000002"
	runA    = "01999999-0000-7000-8000-0000000000e1"
)

// memRuns is an in-memory RunStore with the Valkey store's semantics: only Start
// creates a run (owned by its tenant); Merge on a run whose key is absent is
// ErrRunTaintLost and never recreates it; the taint set only grows.
type memRuns struct {
	mu       sync.Mutex
	owner    map[string]string
	taint    map[string]Taint
	err      error
	lower    bool // simulate a broken store that returns less than it was given
	renewals int
}

func newMemRuns() *memRuns { return &memRuns{owner: map[string]string{}, taint: map[string]Taint{}} }

func (m *memRuns) Start(_ context.Context, tenantID string, run Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if owner, ok := m.owner[run.ID]; ok && owner != tenantID {
		return ErrRunTenantMismatch
	}
	m.owner[run.ID] = tenantID
	return nil
}

// Renew extends a live run only (never recreates a lost one).
func (m *memRuns) Renew(_ context.Context, tenantID string, run Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	owner, ok := m.owner[run.ID]
	if !ok {
		return ErrRunTaintLost
	}
	if owner != tenantID {
		return ErrRunTenantMismatch
	}
	m.renewals++
	return nil
}

// drop simulates the key disappearing (eviction, failover, expiry).
func (m *memRuns) drop(runID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.owner, runID)
	delete(m.taint, runID)
}

func (m *memRuns) Merge(_ context.Context, tenantID string, run Run, add Taint) (Taint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return Taint{}, m.err
	}
	owner, ok := m.owner[run.ID]
	if !ok {
		return Taint{}, ErrRunTaintLost
	}
	if owner != tenantID {
		return Taint{}, ErrRunTenantMismatch
	}
	m.taint[run.ID] = m.taint[run.ID].Join(add)
	if m.lower {
		return Taint{Classes: []Classification{Public}}, nil
	}
	return m.taint[run.ID], nil
}

func runEnvelope(classes []string, taint string) *platformv1.ActionEnvelopeV1 {
	env := &platformv1.ActionEnvelopeV1{TenantId: tenantA, Classification: classes}
	if taint != "" {
		env.Labels = map[string]string{LabelKey: taint}
	}
	return env
}

// TestPropagateNeverRemovesLabel: taint joins across an AgentRun. After a step that saw
// secret/pii context, a later step's envelope that carries only public is stamped with
// the run's secret level and pii label; nothing is ever removed, and a store that returns
// less than the envelope already carries is refused (monotonicity), leaving the envelope
// unchanged.
func TestPropagateNeverRemovesLabel(t *testing.T) {
	ctx := context.Background()
	runs := newMemRuns()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	if err := runs.Start(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}

	step1 := runEnvelope([]string{"secret"}, "pii,retrieved")
	joined, err := Propagate(ctx, runs, tenantA, run, step1)
	if err != nil || joined.Level() != Secret {
		t.Fatalf("step1: %+v %v", joined, err)
	}
	step2 := runEnvelope([]string{"public"}, "")
	joined, err = Propagate(ctx, runs, tenantA, run, step2)
	if err != nil {
		t.Fatal(err)
	}
	if joined.Level() != Secret || !slices.Equal(joined.Labels, []Label{PII, Retrieved}) {
		t.Fatalf("run taint lost a label or level: %+v", joined)
	}
	got, err := FromEnvelope(step2)
	if err != nil || got.Level() != Secret || !slices.Contains(got.Labels, PII) || !slices.Contains(step2.Classification, "public") {
		t.Fatalf("step2 envelope not stamped with run taint (or lost its own): %+v %v %v", got, step2.Classification, err)
	}
	// A third step adds a new label; the earlier ones remain.
	step3 := runEnvelope([]string{"internal"}, "tool-output")
	if joined, err = Propagate(ctx, runs, tenantA, run, step3); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(joined.Labels, []Label{PII, Retrieved, "tool-output"}) || joined.Level() != Secret {
		t.Fatalf("run taint after step3: %+v", joined)
	}

	// Monotonicity: a store that answers below the envelope's own taint is refused and the
	// envelope is untouched.
	broken := newMemRuns()
	broken.lower = true
	_ = broken.Start(ctx, tenantA, run)
	env := runEnvelope([]string{"secret"}, "pii")
	before := fmt.Sprint(env.Classification, env.Labels)
	if _, err = Propagate(ctx, broken, tenantA, run, env); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("lowering store accepted: %v", err)
	}
	if fmt.Sprint(env.Classification, env.Labels) != before {
		t.Fatal("envelope changed on a refused propagation")
	}
	// Store unavailable fails closed (error, envelope unchanged).
	down := newMemRuns()
	down.err = errors.New("valkey down")
	if _, err = Propagate(ctx, down, tenantA, run, env); err == nil || fmt.Sprint(env.Classification, env.Labels) != before {
		t.Fatalf("unavailable store: %v", err)
	}
	// Another tenant cannot join (or read) this run's taint.
	if _, err = Propagate(ctx, runs, tenantB, run, runEnvelope([]string{"public"}, "")); !errors.Is(err, ErrRunTenantMismatch) {
		t.Fatalf("cross-tenant run: %v", err)
	}
	// Invalid inputs fail closed before the store is reached.
	for name, bad := range map[string]func() error{
		"nil store": func() error { _, e := Propagate(ctx, nil, tenantA, run, runEnvelope([]string{"public"}, "")); return e },
		"bad run id": func() error {
			_, e := Propagate(ctx, runs, tenantA, Run{ID: "run-1", LeaseUntil: run.LeaseUntil}, runEnvelope([]string{"public"}, ""))
			return e
		},
		"expired lease": func() error {
			_, e := Propagate(ctx, runs, tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)}, runEnvelope([]string{"public"}, ""))
			return e
		},
		"bad tenant": func() error {
			_, e := Propagate(ctx, runs, "tenant-a", run, runEnvelope([]string{"public"}, ""))
			return e
		},
		"unclassified": func() error { _, e := Propagate(ctx, runs, tenantA, run, runEnvelope(nil, "pii")); return e },
	} {
		if err := bad(); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Run binding travels in the context.
	if _, ok := RunFrom(ctx); ok {
		t.Fatal("empty context has a run")
	}
	if got, ok := RunFrom(WithRun(ctx, run)); !ok || got != run {
		t.Fatalf("RunFrom = %+v %v", got, ok)
	}
	if RunKey(runA) != "taint:run:"+runA {
		t.Fatalf("RunKey = %s", RunKey(runA))
	}
}

// TestRunTaintLostDenies: a run whose taint key is gone (deleted mid-run, expired and
// then "renewed", never started) is ErrRunTaintLost: the earlier SECRET/pii taint is
// never silently replaced by the current step's taint.
func TestRunTaintLostDenies(t *testing.T) {
	ctx := context.Background()
	runs := newMemRuns()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	if _, err := Propagate(ctx, runs, tenantA, run, runEnvelope([]string{"public"}, "")); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("never started: %v", err)
	}
	if err := runs.Start(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	if _, err := Propagate(ctx, runs, tenantA, run, runEnvelope([]string{"secret"}, "pii")); err != nil {
		t.Fatal(err)
	}
	runs.drop(runA)
	env := runEnvelope([]string{"public"}, "")
	if _, err := Propagate(ctx, runs, tenantA, run, env); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("key lost mid-run: %v", err)
	}
	if len(env.Labels) != 0 || len(env.Classification) != 1 {
		t.Fatalf("envelope changed on a lost run: %v %v", env.Classification, env.Labels)
	}
	if _, err := Propagate(ctx, runs, tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(time.Hour)}, env); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("renewed lease after loss: %v", err)
	}
	if err := runs.Start(ctx, tenantB, Run{ID: "01999999-0000-7000-8000-0000000000e2", LeaseUntil: run.LeaseUntil}); err != nil {
		t.Fatal(err)
	}
	if err := runs.Start(ctx, tenantA, Run{ID: "01999999-0000-7000-8000-0000000000e2", LeaseUntil: run.LeaseUntil}); !errors.Is(err, ErrRunTenantMismatch) {
		t.Fatalf("foreign start: %v", err)
	}
}

// fakeValkey answers AUTH and returns a scripted raw reply to EVAL, recording commands.
type fakeValkey struct {
	ln       net.Listener
	mu       sync.Mutex
	commands [][]string
	eval     string
}

func startFakeValkey(t *testing.T, eval string) *fakeValkey {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeValkey{ln: ln, eval: eval}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeValkey) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		args, err := readCommandForTest(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.commands = append(f.commands, args)
		f.mu.Unlock()
		reply := f.eval
		if strings.ToUpper(args[0]) == "AUTH" {
			reply = "+OK\r\n"
			if args[1] != "pw" {
				reply = "-WRONGPASS invalid\r\n"
			}
		}
		if _, err = io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

func readCommandForTest(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "*") {
		return nil, errors.New("bad command")
	}
	n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
		buf := make([]byte, size+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

func bulkArray(items ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(items))
	for _, it := range items {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(it), it)
	}
	return b.String()
}

// TestValkeyRunStoreProtocolFailsClosed: Merge is one atomic EVAL (existence and owner
// check before any write, SADD, TTL extended relative to the Valkey clock with a grace
// margin, SMEMBERS); Start is one atomic EVAL that creates the key with its owner and
// started marker. Lost key, foreign owner, missing marker, unknown member, malformed or
// error replies and a bad password all fail closed.
func TestValkeyRunStoreProtocolFailsClosed(t *testing.T) {
	ctx := context.Background()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	add, _ := NewTaint([]string{"secret"}, []string{"pii"})
	good := bulkArray("o:"+tenantA, "s:started", "c:secret", "c:internal", "l:pii", "l:retrieved")
	f := startFakeValkey(t, good)
	store, err := NewValkeyRunStore(f.ln.Addr().String(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Merge(ctx, tenantA, run, add)
	if err != nil || got.Level() != Secret || !slices.Equal(got.Labels, []Label{PII, Retrieved}) || !slices.Equal(got.Classes, []Classification{Internal, Secret}) {
		t.Fatalf("Merge = %+v %v", got, err)
	}
	f.mu.Lock()
	cmds := f.commands
	f.mu.Unlock()
	if len(cmds) != 2 || cmds[0][0] != "AUTH" || cmds[1][0] != "EVAL" || cmds[1][1] != mergeScript || cmds[1][2] != "1" || cmds[1][3] != RunKey(runA) ||
		cmds[1][4] != "o:"+tenantA || !slices.Equal(cmds[1][6:], []string{"c:secret", "l:pii"}) {
		t.Fatalf("commands %q", cmds)
	}
	ttl, _ := strconv.ParseInt(cmds[1][5], 10, 64)
	if min := (time.Minute + RunTaintGrace - 5*time.Second).Milliseconds(); ttl < min || ttl > (time.Minute+RunTaintGrace).Milliseconds() {
		t.Fatalf("ttl %dms is not lease remaining plus grace", ttl)
	}

	for name, c := range map[string]struct {
		reply string
		want  error
	}{
		"lost key":       {"-TAINT_LOST run taint key missing\r\n", ErrRunTaintLost},
		"foreign owner":  {"-TAINT_OWNER run owned by another tenant\r\n", ErrRunTenantMismatch},
		"second owner":   {bulkArray("o:"+tenantA, "o:"+tenantB, "s:started", "c:secret"), ErrRunTenantMismatch},
		"no marker":      {bulkArray("o:"+tenantA, "c:secret"), ErrRunTaintLost},
		"unknown member": {bulkArray("o:"+tenantA, "s:started", "x:secret"), ErrInvalidTaint},
		"forged level":   {bulkArray("o:"+tenantA, "s:started", "c:restricted"), ErrInvalidTaint},
		"no owner":       {bulkArray("s:started", "c:secret"), ErrInvalidTaint},
		"other error":    {"-ERR boom\r\n", ErrRunStoreUnavailable},
		"malformed":      {"?what\r\n", ErrRunStoreUnavailable},
		"integer":        {":7\r\n", ErrRunStoreUnavailable},
		"nil array":      {"*-1\r\n", ErrRunStoreUnavailable},
		// Get reads a started run without a level; Merge keeps refusing one.
		"no level": {bulkArray("o:"+tenantA, "s:started"), ErrInvalidTaint},
	} {
		fb := startFakeValkey(t, c.reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if got, err := s.Merge(ctx, tenantA, run, add); !errors.Is(err, c.want) {
			t.Fatalf("%s: %+v %v, want %v", name, got, err, c.want)
		}
	}
	// Start: one EVAL of the start script; owner conflicts and errors fail.
	fs := startFakeValkey(t, "+OK\r\n")
	s, _ := NewValkeyRunStore(fs.ln.Addr().String(), "pw")
	if err = s.Start(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	if c := fs.commands[1]; c[0] != "EVAL" || c[1] != startScript || c[3] != RunKey(runA) || c[4] != "o:"+tenantA {
		t.Fatalf("start command %q", c)
	}
	fs.mu.Unlock()
	for reply, want := range map[string]error{"-TAINT_OWNER x\r\n": ErrRunTenantMismatch, "-ERR x\r\n": ErrRunStoreUnavailable, ":1\r\n": ErrRunStoreUnavailable} {
		fb := startFakeValkey(t, reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if err := s.Start(ctx, tenantA, run); !errors.Is(err, want) {
			t.Fatalf("start %q: %v", reply, err)
		}
	}
	if err = s.Start(ctx, tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)}); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("start with expired lease: %v", err)
	}
	wrong, _ := NewValkeyRunStore(f.ln.Addr().String(), "wrong")
	if _, err := wrong.Merge(ctx, tenantA, run, add); err == nil {
		t.Fatal("bad password accepted")
	}
	if _, err := NewValkeyRunStore("", "pw"); err == nil {
		t.Fatal("empty address accepted")
	}
	if _, err := NewValkeyRunStore("127.0.0.1:1", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	if _, err := store.Merge(ctx, tenantA, run, Taint{}); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("empty taint merged: %v", err)
	}
}

// TestValkeyRunStoreGetReadsWithoutWriting: Get is one EVAL of the read-only
// getScript with the run key and the owner member and nothing else (no TTL, no member), so it
// never extends, writes or recreates a key. A started run nothing was merged into reads as the
// empty taint; every reply Merge refuses, Get refuses the same way; an invalid id sends nothing;
// a store it cannot reach or whose AUTH fails is ErrRunStoreUnavailable, never an empty taint.
func TestValkeyRunStoreGetReadsWithoutWriting(t *testing.T) {
	ctx := context.Background()
	f := startFakeValkey(t, bulkArray("o:"+tenantA, "s:started", "c:confidential", "c:internal", "l:pii", "l:retrieved"))
	store, err := NewValkeyRunStore(f.ln.Addr().String(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, tenantA, runA)
	if err != nil || !slices.Equal(got.Classes, []Classification{Internal, Confidential}) || !slices.Equal(got.Labels, []Label{PII, Retrieved}) {
		t.Fatalf("Get = %+v %v", got, err)
	}
	f.mu.Lock()
	cmds := f.commands
	f.mu.Unlock()
	if len(cmds) != 2 || !slices.Equal(cmds[0], []string{"AUTH", "pw"}) ||
		!slices.Equal(cmds[1], []string{"EVAL", getScript, "1", RunKey(runA), "o:" + tenantA}) {
		t.Fatalf("commands %q: want AUTH then EVAL getScript 1 key owner (five arguments: no TTL, no member)", cmds)
	}

	clean := startFakeValkey(t, bulkArray("o:"+tenantA, "s:started"))
	cs, _ := NewValkeyRunStore(clean.ln.Addr().String(), "pw")
	if got, err := cs.Get(ctx, tenantA, runA); err != nil || len(got.Classes) != 0 || len(got.Labels) != 0 {
		t.Fatalf("clean started run = %+v %v, want the empty taint", got, err)
	}

	for name, c := range map[string]struct {
		reply string
		want  error
	}{
		"lost key":       {"-TAINT_LOST run taint key missing\r\n", ErrRunTaintLost},
		"not started":    {"-TAINT_LOST run not started\r\n", ErrRunTaintLost},
		"foreign owner":  {"-TAINT_OWNER run owned by another tenant\r\n", ErrRunTenantMismatch},
		"second owner":   {bulkArray("o:"+tenantA, "o:"+tenantB, "s:started", "c:secret"), ErrRunTenantMismatch},
		"no marker":      {bulkArray("o:"+tenantA, "c:secret"), ErrRunTaintLost},
		"unknown member": {bulkArray("o:"+tenantA, "s:started", "x:secret"), ErrInvalidTaint},
		"forged level":   {bulkArray("o:"+tenantA, "s:started", "c:restricted"), ErrInvalidTaint},
		"no owner":       {bulkArray("s:started", "c:secret"), ErrInvalidTaint},
		"other error":    {"-ERR boom\r\n", ErrRunStoreUnavailable},
		"malformed":      {"?what\r\n", ErrRunStoreUnavailable},
		"integer":        {":7\r\n", ErrRunStoreUnavailable},
		"nil array":      {"*-1\r\n", ErrRunStoreUnavailable},
	} {
		fb := startFakeValkey(t, c.reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if got, err := s.Get(ctx, tenantA, runA); !errors.Is(err, c.want) {
			t.Fatalf("%s: %+v %v, want %v", name, got, err, c.want)
		}
	}

	silent := startFakeValkey(t, bulkArray("o:"+tenantA, "s:started"))
	ss, _ := NewValkeyRunStore(silent.ln.Addr().String(), "pw")
	for name, ids := range map[string][2]string{
		"invalid tenant":   {"not-a-tenant", runA},
		"uuidv4 tenant":    {"01999999-0000-4000-8000-000000000001", runA},
		"invalid run":      {tenantA, "not-a-run"},
		"uppercase run id": {tenantA, "01999999-0000-7000-8000-0000000000E1"},
		"empty run":        {tenantA, ""},
	} {
		if _, err := ss.Get(ctx, ids[0], ids[1]); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: %v, want ErrInvalidTaint", name, err)
		}
	}
	silent.mu.Lock()
	sent := len(silent.commands)
	silent.mu.Unlock()
	if sent != 0 {
		t.Fatalf("an invalid id reached the store: %d commands", sent)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	down, _ := NewValkeyRunStore(closed, "pw")
	if got, err := down.Get(ctx, tenantA, runA); !errors.Is(err, ErrRunStoreUnavailable) {
		t.Fatalf("closed port = %+v %v, want ErrRunStoreUnavailable", got, err)
	}
	wrong, _ := NewValkeyRunStore(f.ln.Addr().String(), "wrong")
	if got, err := wrong.Get(ctx, tenantA, runA); !errors.Is(err, ErrRunStoreUnavailable) {
		t.Fatalf("refused AUTH = %+v %v, want ErrRunStoreUnavailable", got, err)
	}

	// An allowlist: the script may only read, so every command is one of the three reads, and all three are used.
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`redis\.call\('([A-Za-z]+)'`).FindAllStringSubmatch(getScript, -1) {
		switch m[1] {
		case "EXISTS", "SISMEMBER", "SMEMBERS":
			seen[m[1]] = true
		default:
			t.Fatalf("getScript sends %s, want only EXISTS, SISMEMBER and SMEMBERS", m[1])
		}
	}
	for _, read := range []string{"EXISTS", "SISMEMBER", "SMEMBERS"} {
		if !seen[read] {
			t.Fatalf("getScript never sends %s", read)
		}
	}
}
