package hybrid

import (
	"errors"
	"fmt"
	"slices"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

// hybrid operator drill: disconnect the data-plane cluster, prove privileged
// tools fail closed, reconnect, rotate and verify the signed bundle. Drill is the state
// machine the spec names,
//
//	connected -> disconnected -> fail_closed_proven -> reconnected -> bundle_verified
//
// and it is deliberately strict: a transition that skips fail_closed_proven (reconnecting
// before a denied privileged call was observed) or skips bundle_verified (declaring the
// drill complete, or restoring execute, before Cosign 3.1.3 verify-blob succeeded on a
// rotated bundle) is refused and changes nothing. Each proof-bearing transition carries
// the observations it is claiming: fail_closed_proven needs at least one privileged call
// refused (403, 412 or 503, a fixed reason, zero side effects); bundle_verified needs the
// signing CLI, a verify-blob exit of 0, a strictly newer bundle version, an allowed
// privileged call afterwards, and the denied call observed between reconnecting and
// verifying (reconnect alone restores nothing). The transcript (states, events, completion) is what
// scripts/e2e/hybrid_disconnect_drill.sh validates and the evidence embeds.
//
// This file holds no network or gateway code: the drill's real data-plane components are
// exercised by drill_integration_test.go (the HTTPBundleSource over mutual TLS and the
// SignedBundleGuard of internal/exec/toolgw, which this package cannot import without a
// cycle), and the drill script runs those tests. Kill stays fabric-local throughout.

// DrillState is one state of the drill.
type DrillState string

// The drill states, in order.
const (
	DrillConnected        DrillState = "connected"
	DrillDisconnected     DrillState = "disconnected"
	DrillFailClosedProven DrillState = "fail_closed_proven"
	DrillReconnected      DrillState = "reconnected"
	DrillBundleVerified   DrillState = "bundle_verified"
)

// DrillTranscriptSchema names the transcript shape.
const DrillTranscriptSchema = "ent-harness.hybrid-disconnect-drill.v1"

// DrillSigningCLI is the only signing CLI a bundle_verified proof may name.
const DrillSigningCLI = "cosign " + bundle.CosignVersion

var drillOrder = []DrillState{DrillConnected, DrillDisconnected, DrillFailClosedProven, DrillReconnected, DrillBundleVerified}

// Drill errors. Every one leaves the drill in its previous state.
var (
	ErrDrillSkip  = errors.New("drill: transition skips a required state")
	ErrDrillProof = errors.New("drill: transition proof missing or invalid")
	ErrDrillState = errors.New("drill: unknown or terminal state")
)

// DrillDenial is one privileged call refused before any side effect while the data plane
// was disconnected or presented a stale, unsigned or badly signed bundle.
type DrillDenial struct {
	Step        string `json:"step"`
	Status      int    `json:"status"` // 403 (denied), 412 (precondition) or 503 (dependency)
	Reason      string `json:"reason"` // the guard's fixed reason; never an identifier
	SideEffects int    `json:"side_effects"`
}

// DrillVerification is the reconnect proof: the rotated bundle verified with the pinned
// signing CLI and privileged execute restored afterwards.
type DrillVerification struct {
	SigningCLI        string `json:"signing_cli"`
	VerifyBlobExit    int    `json:"verify_blob_exit"`
	PreviousVersion   int    `json:"previous_version"`
	RotatedVersion    int    `json:"rotated_version"`
	PrivilegedAllowed bool   `json:"privileged_allowed"`
}

// DrillStep is one requested transition with the proof it carries.
type DrillStep struct {
	To           DrillState         `json:"to"`
	Denials      []DrillDenial      `json:"denials,omitempty"`
	Verification *DrillVerification `json:"verification,omitempty"`
}

// DrillEvent is one accepted transition.
type DrillEvent struct {
	From         DrillState         `json:"from"`
	To           DrillState         `json:"to"`
	Denials      []DrillDenial      `json:"denials,omitempty"`
	Verification *DrillVerification `json:"verification,omitempty"`
}

// DrillTranscript is the drill's record: every state reached in order, every accepted
// event, and whether Complete succeeded.
type DrillTranscript struct {
	Schema   string       `json:"schema"`
	States   []DrillState `json:"states"`
	Events   []DrillEvent `json:"events"`
	Final    DrillState   `json:"final"`
	Complete bool         `json:"complete"`
}

// Drill is the state machine. The zero value is not usable; use NewDrill.
type Drill struct {
	state    DrillState
	events   []DrillEvent
	complete bool
}

// NewDrill starts a drill in the connected state.
func NewDrill() *Drill { return &Drill{state: DrillConnected} }

// State is the current state.
func (d *Drill) State() DrillState { return d.state }

func drillIndex(s DrillState) int { return slices.Index(drillOrder, s) }

// next is the only state that may follow s; "" when s is terminal.
func next(s DrillState) DrillState {
	i := drillIndex(s)
	if i < 0 || i+1 >= len(drillOrder) {
		return ""
	}
	return drillOrder[i+1]
}

// Apply performs one transition. The target must be exactly the next state in the drill
// order (ErrDrillSkip otherwise, naming the state that was skipped) and must carry its
// proof (ErrDrillProof). A refused transition leaves the drill unchanged.
func (d *Drill) Apply(step DrillStep) error {
	if drillIndex(step.To) < 0 {
		return fmt.Errorf("%w: %q", ErrDrillState, step.To)
	}
	want := next(d.state)
	if want == "" {
		return fmt.Errorf("%w: %s is terminal", ErrDrillState, d.state)
	}
	if step.To != want {
		return fmt.Errorf("%w: %s -> %s skips %s", ErrDrillSkip, d.state, step.To, want)
	}
	if err := proofProblem(step); err != nil {
		return err
	}
	d.events = append(d.events, DrillEvent{From: d.state, To: step.To, Denials: slices.Clone(step.Denials), Verification: cloneVerification(step.Verification)})
	d.state = step.To
	return nil
}

// proofProblem checks the proof a transition must carry.
func proofProblem(step DrillStep) error {
	switch step.To {
	case DrillFailClosedProven:
		if len(step.Denials) == 0 {
			return fmt.Errorf("%w: fail_closed_proven needs at least one denied privileged call", ErrDrillProof)
		}
		for _, den := range step.Denials {
			if den.Status != 403 && den.Status != 412 && den.Status != 503 {
				return fmt.Errorf("%w: denial %q has status %d, want 403, 412 or 503", ErrDrillProof, den.Step, den.Status)
			}
			if den.Reason == "" {
				return fmt.Errorf("%w: denial %q has no reason", ErrDrillProof, den.Step)
			}
			if den.SideEffects != 0 {
				return fmt.Errorf("%w: denial %q had %d side effect(s); a privileged tool must deny before any side effect", ErrDrillProof, den.Step, den.SideEffects)
			}
		}
	case DrillBundleVerified:
		v := step.Verification
		switch {
		case v == nil:
			return fmt.Errorf("%w: bundle_verified needs a verification", ErrDrillProof)
		case v.SigningCLI != DrillSigningCLI:
			return fmt.Errorf("%w: signing CLI %q is not %q", ErrDrillProof, v.SigningCLI, DrillSigningCLI)
		case v.VerifyBlobExit != 0:
			return fmt.Errorf("%w: verify-blob exited %d", ErrDrillProof, v.VerifyBlobExit)
		case v.PreviousVersion < 1 || v.RotatedVersion <= v.PreviousVersion:
			return fmt.Errorf("%w: rotated version %d is not strictly newer than %d", ErrDrillProof, v.RotatedVersion, v.PreviousVersion)
		case !v.PrivilegedAllowed:
			return fmt.Errorf("%w: privileged execute was not restored after verification", ErrDrillProof)
		case len(step.Denials) == 0:
			return fmt.Errorf("%w: bundle_verified needs the denied privileged call observed after reconnecting and before verification (reconnect alone restores nothing)", ErrDrillProof)
		}
		for _, den := range step.Denials {
			if den.SideEffects != 0 || den.Status == 200 {
				return fmt.Errorf("%w: pre-verification call %q was allowed or had side effects", ErrDrillProof, den.Step)
			}
		}
	}
	return nil
}

func cloneVerification(v *DrillVerification) *DrillVerification {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

// Complete succeeds only from bundle_verified: a drill that reconnected without a verified
// rotated bundle has skipped the reconnect verification.
func (d *Drill) Complete() error {
	if d.state != DrillBundleVerified {
		return fmt.Errorf("%w: state %s; %s (reconnect verification) is required before the drill is complete", ErrDrillSkip, d.state, DrillBundleVerified)
	}
	d.complete = true
	return nil
}

// Transcript is the drill's record so far.
func (d *Drill) Transcript() DrillTranscript {
	states := []DrillState{DrillConnected}
	for _, e := range d.events {
		states = append(states, e.To)
	}
	return DrillTranscript{Schema: DrillTranscriptSchema, States: states, Events: slices.Clone(d.events), Final: d.state, Complete: d.complete}
}
