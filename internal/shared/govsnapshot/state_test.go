package govsnapshot

import (
	"errors"
	"testing"
	"time"
)

func TestFreshness(t *testing.T) {
	head := func(at time.Time, ttl int) Head {
		return Head{Schema: HeadSchema, TenantID: tenantA, Sequence: 1, SnapshotDigest: zeroHex, IssuedAt: at, TTLSeconds: ttl}
	}
	w := Window{TTL: 30 * time.Second, Skew: 5 * time.Second}
	cases := []struct {
		name string
		w    Window
		h    Head
		want error
	}{
		{"at the stale edge", w, head(t0.Add(-35*time.Second), 30), nil},
		{"past the stale edge", w, head(t0.Add(-36*time.Second), 30), ErrStale},
		{"at the future edge", w, head(t0.Add(5*time.Second), 30), nil},
		{"past the future edge", w, head(t0.Add(6*time.Second), 30), ErrFuture},
		{"the plane's TTL is smaller", Window{TTL: 10 * time.Second, Skew: 5 * time.Second}, head(t0.Add(-16*time.Second), 30), ErrStale},
		{"the head's TTL is smaller", w, head(t0.Add(-9*time.Second), 3), ErrStale},
		{"a nanosecond past the future edge", w, head(t0.Add(5*time.Second+time.Nanosecond), 30), ErrFuture},
		{"a nanosecond past the stale edge", w, head(t0.Add(-35*time.Second-time.Nanosecond), 30), ErrStale},
	}
	for _, c := range cases {
		if err := c.w.Fresh(c.h, t0); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	s := newSigner(t, "gov-1")
	if _, _, err := s.SignHead(Head{TenantID: tenantA, Sequence: 1, SnapshotDigest: zeroHex, IssuedAt: t0, TTLSeconds: 31}); !errors.Is(err, ErrMalformed) {
		t.Errorf("ttl_seconds 31: %v", err)
	}
	if _, _, err := s.SignHead(Head{TenantID: tenantA, Sequence: 1, SnapshotDigest: zeroHex, IssuedAt: t0, TTLSeconds: 0}); !errors.Is(err, ErrMalformed) {
		t.Errorf("ttl_seconds 0: %v", err)
	}
	v := newVerifier(t, tenantA, s)
	// A served head with ttl_seconds 0 is malformed before its digest is looked at (content comes first).
	if _, err := v.Head(replaceOnce(t, signHead(t, s, tenantA, 1, zeroHex, t0, 1), `"ttl_seconds":1`, `"ttl_seconds":0`)); !errors.Is(err, ErrMalformed) {
		t.Errorf("a served ttl_seconds 0: %v", err)
	}
	var st State
	_, err := st.AcceptHead(v, signHead(t, s, tenantA, 1, zeroHex, t0.Add(-40*time.Second), 30), t0)
	wantErr(t, "stale head", err, ErrStale)
	_, err = st.AcceptHead(v, signHead(t, s, tenantA, 1, zeroHex, t0.Add(20*time.Second), 30), t0)
	wantErr(t, "future head", err, ErrFuture)
}

func TestHeadFloor(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	first, firstWire := signSnapshot(t, s, fixture(tenantA, 2))
	other, _ := signSnapshot(t, s, fixture(tenantA, 3))
	var st State
	st, err := st.AcceptHead(v, signHead(t, s, tenantA, 2, first.Digest, t0, 30), t0)
	if err == nil {
		st, err = st.AcceptSnapshot(v, firstWire)
	}
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(2 * time.Second)
	refused := []struct {
		name     string
		sequence int64
		digest   string
		at       time.Time
	}{
		{"a lower sequence", 1, first.Digest, t0.Add(time.Second)},
		{"an earlier issued_at", 2, first.Digest, t0.Add(-time.Second)},
		{"the same sequence naming another snapshot", 2, other.Digest, t0.Add(time.Second)},
	}
	for _, c := range refused {
		got, err := st.AcceptHead(v, signHead(t, s, tenantA, c.sequence, c.digest, c.at, 30), now)
		wantErr(t, c.name, err, ErrRollback)
		if p, err := got.Usable(v, now); err != nil || p.Head.IssuedAt != t0 {
			t.Errorf("%s: the refusal changed the held pair: %+v %v", c.name, p.Head, err)
		}
	}
	// A future head is refused and does not move the floor: a head issued now is still accepted after it.
	_, err = st.AcceptHead(v, signHead(t, s, tenantA, 9, other.Digest, now.Add(time.Minute), 30), now)
	wantErr(t, "future head", err, ErrFuture)
	if st, err = st.AcceptHead(v, signHead(t, s, tenantA, 2, first.Digest, now, 30), now); err != nil {
		t.Errorf("the same head, issued later: %v", err)
	}
	// The floor's issued_at rises within one sequence: a head issued earlier than the one just accepted is refused,
	// although it is later than the first head of the sequence.
	_, err = st.AcceptHead(v, signHead(t, s, tenantA, 2, first.Digest, t0.Add(time.Second), 30), now)
	wantErr(t, "the same head, issued before the one just accepted", err, ErrRollback)
	if _, err = st.AcceptHead(v, signHead(t, s, tenantA, 2, first.Digest, now, 30), now); err != nil {
		t.Errorf("the same head again: %v", err)
	}
	if _, err = st.AcceptHead(v, signHead(t, s, tenantA, 3, other.Digest, now, 30), now); err != nil {
		t.Errorf("a higher sequence: %v", err)
	}
}

func TestPairSwap(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	one, oneWire := signSnapshot(t, s, fixture(tenantA, 1))
	alt := fixture(tenantA, 1)
	alt.TrustScores[0].TrustScore = 10
	_, altWire := signSnapshot(t, s, alt) // another body under the same sequence
	two, twoWire := signSnapshot(t, s, fixture(tenantA, 2))
	var st State
	if _, err := st.Usable(v, t0); !errors.Is(err, ErrUnavailable) {
		t.Errorf("empty state usable: %v", err)
	}
	_, err := st.AcceptSnapshot(v, oneWire)
	wantErr(t, "snapshot before any head", err, ErrMismatch)

	st, err = st.AcceptHead(v, signHead(t, s, tenantA, 1, one.Digest, t0, 30), t0)
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := st.Wants(); !ok || d != one.Digest {
		t.Errorf("wants %q %v, want the first snapshot", d, ok)
	}
	if _, err := st.Usable(v, t0); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a head without its snapshot is usable: %v", err)
	}
	_, err = st.AcceptSnapshot(v, altWire)
	wantErr(t, "a snapshot the head does not name (same sequence)", err, ErrMismatch)
	_, err = st.AcceptSnapshot(v, twoWire)
	wantErr(t, "a snapshot the head does not name (newer)", err, ErrMismatch)
	if st, err = st.AcceptSnapshot(v, oneWire); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Wants(); ok {
		t.Error("wants a snapshot it holds")
	}

	// A head naming the held snapshot refreshes the pair.
	t1 := t0.Add(20 * time.Second)
	if st, err = st.AcceptHead(v, signHead(t, s, tenantA, 1, one.Digest, t1, 30), t1); err != nil {
		t.Fatal(err)
	}
	if p, err := st.Usable(v, t0.Add(40*time.Second)); err != nil || !p.Head.IssuedAt.Equal(t1) {
		t.Errorf("refreshed pair: %+v %v", p.Head, err)
	}

	// A newer head naming another snapshot: the held pair stays usable on its own head, never extended by the newer.
	t2 := t0.Add(30 * time.Second)
	if st, err = st.AcceptHead(v, signHead(t, s, tenantA, 2, two.Digest, t2, 30), t2); err != nil {
		t.Fatal(err)
	}
	if d, ok := st.Wants(); !ok || d != two.Digest {
		t.Errorf("wants %q %v, want the second snapshot", d, ok)
	}
	if p, err := st.Usable(v, t2); err != nil || p.Snapshot.Digest != one.Digest {
		t.Errorf("while the new snapshot downloads: %+v %v", p.Snapshot.Digest, err)
	}
	late := t1.Add(36 * time.Second) // past the held head's window, inside the newer head's
	if _, err := st.Usable(v, late); !errors.Is(err, ErrUnavailable) {
		t.Errorf("the newer head extended the held pair: %v", err)
	}
	if st, err = st.AcceptSnapshot(v, twoWire); err != nil {
		t.Fatal(err)
	}
	if p, err := st.Usable(v, late); err != nil || p.Snapshot.Digest != two.Digest || p.Head.Sequence != 2 {
		t.Errorf("after the swap: %+v %v", p.Head, err)
	}

	// A head naming the held digest under another sequence names nothing held.
	t3 := t2.Add(time.Second)
	if st, err = st.AcceptHead(v, signHead(t, s, tenantA, 3, two.Digest, t3, 30), t3); err != nil {
		t.Fatal(err)
	}
	if p, err := st.Usable(v, t3); err != nil || p.Head.Sequence != 2 {
		t.Errorf("a head of another sequence refreshed the pair: %+v %v", p.Head, err)
	}
	_, err = st.AcceptSnapshot(v, twoWire)
	wantErr(t, "a snapshot of another sequence", err, ErrMismatch)
}

// TestRefusalsKeepState: every refusal returns the state it was given (the held pair and the floor), and the floor
// holds before any snapshot is held.
func TestRefusalsKeepState(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	held, heldWire := signSnapshot(t, s, fixture(tenantA, 2))
	_, otherWire := signSnapshot(t, s, fixture(tenantA, 3))
	var st State
	st, err := st.AcceptHead(v, signHead(t, s, tenantA, 2, held.Digest, t0, 30), t0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.AcceptHead(v, signHead(t, s, tenantA, 1, held.Digest, t0, 30), t0)
	wantErr(t, "a lower sequence before any snapshot is held", err, ErrRollback)
	if st, err = st.AcceptSnapshot(v, heldWire); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(2 * time.Second)
	refusals := []struct {
		name string
		do   func() (State, error)
		want error
	}{
		{"a head that does not verify", func() (State, error) { return st.AcceptHead(v, []byte(`{}`), now) }, ErrSchema},
		{"a stale head", func() (State, error) {
			return st.AcceptHead(v, signHead(t, s, tenantA, 2, held.Digest, now.Add(-time.Minute), 30), now)
		}, ErrStale},
		{"a future head", func() (State, error) {
			return st.AcceptHead(v, signHead(t, s, tenantA, 2, held.Digest, now.Add(time.Minute), 30), now)
		}, ErrFuture},
		{"a snapshot that does not verify", func() (State, error) { return st.AcceptSnapshot(v, []byte(`{}`)) }, ErrSchema},
		{"a snapshot the head does not name", func() (State, error) { return st.AcceptSnapshot(v, otherWire) }, ErrMismatch},
	}
	for _, c := range refusals {
		got, err := c.do()
		wantErr(t, c.name, err, c.want)
		if p, err := got.Usable(v, now); err != nil || !p.Head.IssuedAt.Equal(t0) || p.Snapshot.Digest != held.Digest {
			t.Errorf("%s: the refusal changed the held pair: %+v %v", c.name, p.Head, err)
		}
		if d, ok := got.Wants(); ok {
			t.Errorf("%s: the refusal changed the floor: wants %s", c.name, d)
		}
	}
}
