package hybrid

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unit tests: the drill state machine rejects a skip of fail_closed_proven
// and a skip of reconnect verification (bundle_verified). Sequences come from
// testdata/drill-skip-failclosed.json; every sequence starts at connected.

type drillFixture struct {
	Sequences []drillSequence `json:"sequences"`
}

type drillSequence struct {
	Name       string      `json:"name"`
	Steps      []DrillStep `json:"steps"`
	Complete   bool        `json:"complete"`
	Error      string      `json:"error"` // skip | proof | ""
	StateAfter DrillState  `json:"state_after"`
}

func loadDrillFixture(t testing.TB) drillFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "drill-skip-failclosed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx drillFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Sequences) == 0 {
		t.Fatal("fixture holds no sequences")
	}
	return fx
}

func sequencesNamed(t testing.TB, fx drillFixture, prefix string) []drillSequence {
	t.Helper()
	var out []drillSequence
	for _, s := range fx.Sequences {
		if strings.HasPrefix(s.Name, prefix) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		t.Fatalf("fixture holds no sequence named %s*", prefix)
	}
	return out
}

// runSequence applies every step; the error of the last applied step (or of Complete when
// the sequence asks for it) is returned, and the drill is returned for state inspection.
func runSequence(t testing.TB, s drillSequence) (*Drill, error) {
	t.Helper()
	d := NewDrill()
	var last error
	for i, step := range s.Steps {
		last = d.Apply(step)
		if last != nil && i < len(s.Steps)-1 {
			t.Fatalf("%s: step %d (%s) failed before the last step: %v", s.Name, i, step.To, last)
		}
	}
	if last == nil && s.Complete {
		last = d.Complete()
	}
	return d, last
}

func wantSentinel(t testing.TB, name string, err error, sentinel string) {
	t.Helper()
	switch sentinel {
	case "skip":
		if !errors.Is(err, ErrDrillSkip) {
			t.Fatalf("%s: err = %v, want ErrDrillSkip", name, err)
		}
	case "proof":
		if !errors.Is(err, ErrDrillProof) {
			t.Fatalf("%s: err = %v, want ErrDrillProof", name, err)
		}
	case "":
		if err != nil {
			t.Fatalf("%s: unexpected error %v", name, err)
		}
	default:
		t.Fatalf("%s: unknown sentinel %q", name, sentinel)
	}
}

func TestDrillRejectsSkipFailClosed(t *testing.T) {
	fx := loadDrillFixture(t)
	for _, s := range sequencesNamed(t, fx, "skip_fail_closed") {
		t.Run(s.Name, func(t *testing.T) {
			if s.Error != "skip" {
				t.Fatalf("fixture sequence %s must expect skip, has %q", s.Name, s.Error)
			}
			d, err := runSequence(t, s)
			wantSentinel(t, s.Name, err, "skip")
			if d.State() != s.StateAfter {
				t.Fatalf("%s: state after rejected skip = %s, want %s (a rejected transition changes nothing)", s.Name, d.State(), s.StateAfter)
			}
			if !strings.Contains(err.Error(), string(DrillFailClosedProven)) {
				t.Fatalf("%s: error does not name the skipped state %s: %v", s.Name, DrillFailClosedProven, err)
			}
			if d.Complete() == nil {
				t.Fatalf("%s: Complete succeeded after a rejected skip", s.Name)
			}
		})
	}
	// A direct API check without the fixture: disconnected -> reconnected.
	d := NewDrill()
	if err := d.Apply(DrillStep{To: DrillDisconnected}); err != nil {
		t.Fatal(err)
	}
	if err := d.Apply(DrillStep{To: DrillReconnected}); !errors.Is(err, ErrDrillSkip) || d.State() != DrillDisconnected {
		t.Fatalf("disconnected -> reconnected: err=%v state=%s", err, d.State())
	}
}

func TestDrillRejectsSkipReconnectVerify(t *testing.T) {
	fx := loadDrillFixture(t)
	for _, s := range sequencesNamed(t, fx, "skip_reconnect_verification") {
		t.Run(s.Name, func(t *testing.T) {
			if s.Error != "skip" {
				t.Fatalf("fixture sequence %s must expect skip, has %q", s.Name, s.Error)
			}
			d, err := runSequence(t, s)
			wantSentinel(t, s.Name, err, "skip")
			if d.State() != s.StateAfter {
				t.Fatalf("%s: state = %s, want %s", s.Name, d.State(), s.StateAfter)
			}
			if !strings.Contains(err.Error(), string(DrillBundleVerified)) {
				t.Fatalf("%s: error does not name the skipped state %s: %v", s.Name, DrillBundleVerified, err)
			}
		})
	}
	// Reconnected without a verified bundle is never complete, and stays reconnected.
	d := NewDrill()
	for _, step := range []DrillStep{
		{To: DrillDisconnected},
		{To: DrillFailClosedProven, Denials: []DrillDenial{{Step: "stale_after_expiry", Status: 412, Reason: "bundle_stale"}}},
		{To: DrillReconnected},
	} {
		if err := d.Apply(step); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Complete(); !errors.Is(err, ErrDrillSkip) {
		t.Fatalf("Complete from reconnected: %v, want ErrDrillSkip", err)
	}
	if err := d.Apply(DrillStep{To: DrillBundleVerified}); !errors.Is(err, ErrDrillProof) || d.State() != DrillReconnected {
		t.Fatalf("bundle_verified without verification: err=%v state=%s", err, d.State())
	}
	// A verification without the denied call observed after reconnecting is not "only after".
	verified := &DrillVerification{SigningCLI: DrillSigningCLI, VerifyBlobExit: 0, PreviousVersion: 1, RotatedVersion: 2, PrivilegedAllowed: true}
	if err := d.Apply(DrillStep{To: DrillBundleVerified, Verification: verified}); !errors.Is(err, ErrDrillProof) || d.State() != DrillReconnected {
		t.Fatalf("bundle_verified without the pre-verification denial: err=%v state=%s", err, d.State())
	}
	if err := d.Apply(DrillStep{To: DrillBundleVerified, Verification: verified,
		Denials: []DrillDenial{{Step: "reconnected_stale_bundle", Status: 412, Reason: "bundle_stale"}}}); err != nil || d.State() != DrillBundleVerified {
		t.Fatalf("bundle_verified with proof: err=%v state=%s", err, d.State())
	}
	if err := d.Complete(); err != nil {
		t.Fatal(err)
	}
}

func TestDrillProofRequirements(t *testing.T) {
	fx := loadDrillFixture(t)
	var seen int
	for _, s := range fx.Sequences {
		if s.Error != "proof" {
			continue
		}
		seen++
		t.Run(s.Name, func(t *testing.T) {
			d, err := runSequence(t, s)
			wantSentinel(t, s.Name, err, "proof")
			if d.State() != s.StateAfter {
				t.Fatalf("%s: state = %s, want %s", s.Name, d.State(), s.StateAfter)
			}
		})
	}
	if seen < 10 {
		t.Fatalf("fixture holds %d proof sequences, want at least 10", seen)
	}
}

func TestDrillValidSequenceAndTranscript(t *testing.T) {
	fx := loadDrillFixture(t)
	valid := sequencesNamed(t, fx, "valid")[0]
	d, err := runSequence(t, valid)
	wantSentinel(t, valid.Name, err, "")
	if d.State() != DrillBundleVerified {
		t.Fatalf("state = %s, want bundle_verified", d.State())
	}
	tr := d.Transcript()
	if !tr.Complete || tr.Final != DrillBundleVerified {
		t.Fatalf("transcript: %+v", tr)
	}
	want := []DrillState{DrillConnected, DrillDisconnected, DrillFailClosedProven, DrillReconnected, DrillBundleVerified}
	if len(tr.States) != len(want) {
		t.Fatalf("states = %v, want %v", tr.States, want)
	}
	for i := range want {
		if tr.States[i] != want[i] {
			t.Fatalf("states = %v, want %v", tr.States, want)
		}
	}
	if len(tr.Events) != 4 || len(tr.Events[1].Denials) != 2 || tr.Events[3].Verification == nil || len(tr.Events[3].Denials) != 2 {
		t.Fatalf("events: %+v", tr.Events)
	}
	// The transcript round-trips as JSON (the drill script parses it).
	raw, err := json.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	var back DrillTranscript
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Schema != DrillTranscriptSchema || !back.Complete || len(back.Events) != 4 || back.Events[3].Verification.RotatedVersion != 2 {
		t.Fatalf("round trip: %+v", back)
	}
	// Terminal: nothing follows bundle_verified.
	if err := d.Apply(DrillStep{To: DrillConnected}); err == nil || d.State() != DrillBundleVerified {
		t.Fatalf("transition after bundle_verified: err=%v state=%s", err, d.State())
	}
	if err := d.Apply(DrillStep{To: "unplugged"}); err == nil {
		t.Fatal("unknown state accepted")
	}
}
