package govsnapshot

import "time"

// Pair is a verified head and the verified snapshot it names: the governance state a plane decides on.
type Pair struct {
	Head     Head
	Snapshot Snapshot
}

// State is what a plane holds: the pair it decides on and the newest head it accepted (the floor, in memory only).
// The zero State holds nothing. It is a value: no method changes its receiver, and on any error a method returns the
// receiver unchanged, so a plane swaps the result in behind one atomic pointer and a failure leaves what it held.
type State struct {
	held   *Pair
	latest *Head
}

// names reports whether h names snap: the same digest and the same sequence.
func names(h Head, snap Snapshot) bool {
	return h.SnapshotDigest == snap.Digest && h.Sequence == snap.Sequence
}

// rollback reports whether h is older than the floor: a lower sequence, an earlier issued_at, or the same sequence
// naming another snapshot.
func rollback(floor, h Head) bool {
	return h.Sequence < floor.Sequence ||
		h.IssuedAt.Before(floor.IssuedAt) ||
		(h.Sequence == floor.Sequence && h.SnapshotDigest != floor.SnapshotDigest)
}

// AcceptHead verifies raw, then its freshness at now, then that it is no rollback of the floor, and makes it the
// floor. A head naming the held snapshot becomes the held pair's head; a head naming another snapshot never extends
// the held pair, whose own head alone keeps it usable while the named snapshot is fetched (Wants). A future-dated or
// stale head is refused and never moves the floor.
func (s State) AcceptHead(v *Verifier, raw []byte, now time.Time) (State, error) {
	h, err := v.Head(raw)
	if err != nil {
		return s, err
	}
	if err = v.window.Fresh(h, now); err != nil {
		return s, err
	}
	if s.latest != nil && rollback(*s.latest, h) {
		return s, ErrRollback
	}
	next := s
	next.latest = &h
	if s.held != nil && names(h, s.held.Snapshot) {
		next.held = &Pair{Head: h, Snapshot: s.held.Snapshot}
	}
	return next, nil
}

// AcceptSnapshot verifies raw and makes it, with the floor head that names it, the held pair. A snapshot the floor
// head does not name (another digest or sequence, or no head yet) is ErrMismatch and is discarded. Because the floor
// only rises, a snapshot below the held one is never named. A copy of the held snapshot signed again under a new key
// (rotation) has the same digest and sequence, so it is taken as the snapshot already held.
func (s State) AcceptSnapshot(v *Verifier, raw []byte) (State, error) {
	snap, err := v.Snapshot(raw)
	if err != nil {
		return s, err
	}
	if s.latest == nil || !names(*s.latest, snap) {
		return s, ErrMismatch
	}
	next := s
	next.held = &Pair{Head: *s.latest, Snapshot: snap}
	return next, nil
}

// Usable is the pair to decide on at now: the held pair while its own head is fresh under the verifier's window,
// otherwise ErrUnavailable (every call is then denied). Freshness is the head's alone: built_at is not a freshness
// input, and the kill snapshot's freshness is judged apart, on the same now. The Pair shares its slices (the
// snapshot's rows and their lists) with the held state, so a caller must not modify it.
func (s State) Usable(v *Verifier, now time.Time) (Pair, error) {
	if v == nil || s.held == nil || v.window.Fresh(s.held.Head, now) != nil {
		return Pair{}, ErrUnavailable
	}
	return *s.held, nil
}

// Wants is the digest of the snapshot to fetch: the one the floor head names when it is not the held snapshot.
func (s State) Wants() (string, bool) {
	if s.latest == nil || (s.held != nil && names(*s.latest, s.held.Snapshot)) {
		return "", false
	}
	return s.latest.SnapshotDigest, true
}
