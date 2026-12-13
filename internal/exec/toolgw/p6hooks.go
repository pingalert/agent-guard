package toolgw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// P6 extension SPI (agp.a2a). This file, p6register.go, p6noop.go and the
// single additive g.runP6 call in gateway.go are owned by. The P3 registrars
// (register.go, hooks.go), the P4 SPI (p4hooks.go, p4register.go, p4noop.go) and
// cmd/tool-gw/main.go are not edited by it.
//
// Order inside invoke: authn -> limiter -> capability -> OPA allow -> [agp.identity on: P4
// delegation -> identity -> risk -> approval] -> [agp.a2a on, agent-to-agent call:
// PeerCallGuard.Allow] -> kill -> observe -> pre-execute audit -> execute. PeerCallGuard is
// the last guard before the kill/observe/execute chain. With agp.a2a off the guard never
// runs and the P3/P4 pipeline is unchanged; with it on and no guard registered every peer
// call is deny-closed (503). Every guard error fails closed before execute: a *DeniedError is
// 403 (audited), a *PreconditionError is 412 (audited), anything else 503.
//
// Classification never trusts a caller-asserted principal type for anything but the root.
// Every call whose authenticated principal is an agent and whose envelope carries a
// delegation_chain is handed to the guard: with one link (Agent acting for its root) it is a
// direct hop, with two or more it is agent-to-agent (the last link is the calling agent).
// The root must be typed USER and every non-root link typed AGENT (anything else is 403
// a2a_peer_invalid before the guard); the guard then proves against the tenant's agent
// registry that the root is not an agent and every non-root link is a live agent, so a
// relabelled link cannot turn a peer hop into a direct one. The Peer is derived only from
// the authenticated principal (bindIdentity already proved the envelope principal), the
// envelope chain and labels, and the registry capability; the guard proves a peer hop
// against the PeerCall the envelope names in labels["a2a_peer_call_id"] and re-verifies the
// grant chain that PeerCall rests on.
//
// agp.a2a requires agp.identity: without the P4 chain check an agent could leave its caller
// out of the chain, so with agp.a2a on and agp.identity off every agent-principal call is
// denied (412 a2a_requires_identity, audited) before execute.

// PeerCallLabel is the ActionEnvelopeV1 label naming the PeerCall that authorizes the hop.
const PeerCallLabel = "a2a_peer_call_id"

// Trust tiers (closed vocabulary restated from internal/modules/governance/a2a/trust.go,
// which exec may not import).
const (
	PeerTierUntrusted = "untrusted"
	PeerTierInternal  = "internal"
	PeerTierProdWrite = "prod-write"
)

// Peer is one agent hop. TrustTier is the tier this call requires (a prod write needs
// prod-write); ChainDepth is the callee's hop depth, len(delegation_chain), counted like a P4
// Delegation (Alice->A = 1 is a direct hop, A->B = 2 is agent-to-agent). Links are the
// non-root chain ids (the agents between the root and the callee; the last is the Caller).
type Peer struct {
	Caller      string
	Callee      string
	Root        string
	Links       []string
	TrustTier   string
	Capability  string
	Environment string
	ChainDepth  int
	PeerCallID  string
	DryRun      bool
}

// PeerCallGuard proves one agent-to-agent hop before the side effect.
type PeerCallGuard interface {
	Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, peer Peer) error
}

// ErrPeerCallGuardNotConfigured is the deny-closed default with agp.a2a on (503).
var ErrPeerCallGuardNotConfigured = errors.New("toolgw: peer call guard not configured")

// runP6 runs the agp.a2a PeerCallGuard for one call that passed every earlier guard. It
// never executes anything.
func (g *Gateway) runP6(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, call Call, rec AuditRecord) error {
	hooks := currentP6()
	if hooks.pack == nil || !hooks.pack(ctx) {
		return nil
	}
	ctx = atStage(ctx, StagePeerCall)
	if envelope.GetPrincipal().GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT && (g.identity == nil || !g.identity(ctx)) {
		return g.p4Denied(ctx, rec, &PreconditionError{Reason: "a2a_requires_identity"})
	}
	peer, isPeer, err := peerOf(envelope, call)
	if err != nil {
		return g.denied(ctx, rec, err)
	}
	if !isPeer {
		return nil
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("toolgw.a2a_chain_depth", peer.ChainDepth),
		attribute.String("toolgw.a2a_required_tier", peer.TrustTier))
	if err = hooks.guard.Allow(ctx, envelope, peer); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	return nil
}

// peerOf derives the hop from structure, not from asserted link types: an agent principal
// with a non-empty chain is always a hop. A PeerCall label on a call that is not a hop is a
// mismatch (403); a root not typed USER or a non-root link not typed AGENT is invalid (403).
func peerOf(envelope *platformv1.ActionEnvelopeV1, call Call) (Peer, bool, error) {
	if envelope == nil {
		return Peer{}, false, deny("a2a_peer_invalid")
	}
	chain := envelope.GetDelegationChain()
	label, labelled := envelope.GetLabels()[PeerCallLabel]
	agent := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
	if envelope.GetPrincipal().GetType() != agent || len(chain) == 0 {
		if labelled {
			return Peer{}, false, deny("a2a_peer_mismatch")
		}
		return Peer{}, false, nil
	}
	if chain[0].GetType() != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return Peer{}, false, deny("a2a_peer_invalid")
	}
	links := make([]string, 0, len(chain)-1)
	for _, link := range chain[1:] {
		if link.GetType() != agent {
			return Peer{}, false, deny("a2a_peer_invalid")
		}
		links = append(links, link.GetId())
	}
	if len(links) == 0 && labelled {
		return Peer{}, false, deny("a2a_peer_mismatch")
	}
	peer := Peer{
		Callee: envelope.GetPrincipal().GetId(), Root: chain[0].GetId(), Links: links,
		TrustTier: requiredPeerTier(call.Environment, call.DryRun), Capability: call.Capability, Environment: call.Environment,
		ChainDepth: len(chain), PeerCallID: label, DryRun: call.DryRun,
	}
	if len(links) > 0 {
		peer.Caller = links[len(links)-1]
	}
	return peer, true, nil
}
