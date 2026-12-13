package toolgw

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/prometheus/client_golang/prometheus"
)

// kill switch wiring. The gateway's kill hook polls the fabric-resident
// signed deny list (internal/shared/kill): Valkey key kill:{tenant_id} with the signed
// file fallback {dir}/{tenant_id}.json, TTL ≤ 30s. Only the fabric and this process are
// on the deny path, so kills hold while control-API / AGP workers are down.
//
// cmd/tool-gw/main.go is not edited: init() reads the TOOLGW_KILL_* environment below.
// With agp.tools on (AGP_TOOLS_ENABLED=true) and the kill configuration missing or
// invalid, a deny-all poller is installed (every call 503 before any side effect).
//
//	TOOLGW_KILL_VALKEY_ADDR      Valkey host:port holding kill:{tenant_id}
//	TOOLGW_KILL_VALKEY_PASSWORD  Valkey AUTH password
//	TOOLGW_KILL_VALKEY_PASSWORD_FILE  file holding that password instead (CredentialFromEnv:
//	                             set exactly one of the two; an unreadable or empty file, or
//	                             both forms set, is the same invalid configuration as a
//	                             missing password here, and a boot error in cmd/tool-gw)
//	TOOLGW_KILL_KEY_ID           key id the snapshots are signed with
//	TOOLGW_KILL_PUBLIC_KEY_FILE  PEM (PKIX) ECDSA P-256 public key for that key id
//	TOOLGW_KILL_FALLBACK_DIR     absolute directory of signed {tenant_id}.json fallbacks
//	TOOLGW_KILL_TTL_SECONDS      gateway poll TTL, 1..30 (default 30)
//	TOOLGW_KILL_SKEW_SECONDS     clock skew tolerated around snapshot issued_at, 1..30
//	                             (default 5)
//
// The poller refreshes each tenant's snapshot in the background every TTL/4 (
// kill.PollerConfig.Refresh); a call polls inline only for a tenant's first call or while its
// refresher is stalled.

// ReasonKilledUpstream is the deny reason of a call whose delegation chain passes through a killed
// agent: the caller itself is not killed. It is the shared guard's.
const ReasonKilledUpstream = kill.ReasonKilledUpstream

// ReasonVersionUnproven is the deny reason of an agent call whose version is not identity-proven
// while an active agent_version kill names a version of the same agent. It
// is the shared guard's.
const ReasonVersionUnproven = kill.ReasonVersionUnproven

// AgentVersionLabel is the envelope label that carries the agent version id.
const AgentVersionLabel = "agent_version_id"

var agentVersionID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// killSubjectFields extracts the kill subject fields from the validated envelope. Only
// an agent principal has an agent id (agent and agent_version kills do not apply to user
// or service callers themselves; the agents they act through are checked on the delegation
// chain, delegationChainIDs). The version label is the caller's word: while an
// agent_version kill names a version of the agent, any other label is denied (version_unproven,
//). A version the caller's SVID proves replaces it in the kill subject (
// SharedKillPoller.Denied, version_claim.go).
func killSubjectFields(envelope *platformv1.ActionEnvelopeV1) (agentID, agentVersion, purpose string) {
	if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		agentID = p.GetId()
	}
	if v := envelope.GetLabels()[AgentVersionLabel]; agentVersionID.MatchString(v) {
		agentVersion = v
	}
	return agentID, agentVersion, envelope.GetPurpose()
}

// delegationChainIDs lists the id of every delegation_chain link of the validated envelope, root
// first. The type a link was given is not consulted: a kill names an id, so a relabelled link
// must still match.
func delegationChainIDs(envelope *platformv1.ActionEnvelopeV1) []string {
	chain := envelope.GetDelegationChain()
	if len(chain) == 0 {
		return nil
	}
	ids := make([]string, 0, len(chain))
	for _, link := range chain {
		ids = append(ids, link.GetId())
	}
	return ids
}

// SharedKillPoller adapts the shared kill guard (kill.Guard) to KillPoller. A kill on the
// caller is (true, nil): 403 kill_switch. A kill on a link of the call's delegation chain is (true,
// *DeniedError killed_upstream): 403 killed_upstream. An active agent_version kill of the
// calling agent with an unproven version is (true, *DeniedError version_unproven): 403
// version_unproven. A guard that cannot decide (no fresh verified snapshot, a call of
// another tenant than the one authentication bound) is an error: 503.
// Every deny comes before any side effect: the gateway runs the kill stage right after argument
// validation (runKill), before the run taint, the first gate and the P4, P6 and hybrid guards, and
// re-checks after the hybrid guard, before the observe gate and the pre-execute audit reservation.
type SharedKillPoller struct {
	Guard *kill.Guard
}

// ErrKillNotConfigured is the deny-all poller's error: agp.tools is on but the kill
// fabric is not configured, so nothing may execute (503).
var ErrKillNotConfigured = errors.New("toolgw: kill switch not configured")

// Denied checks the call through the guard, for the tenant bound to ctx by authentication; a call
// whose tenant differs from ctx fails closed. A version the caller's SVID proves is the subject's
// version, never the label, and is marked proven.
func (s SharedKillPoller) Denied(ctx context.Context, call Call) (bool, error) {
	subject := kill.Subject{TenantID: call.TenantID, AgentVersionID: call.AgentVersionID,
		AgentID: call.AgentID, Tool: call.Capability, Purpose: call.Purpose, Chain: call.DelegationChain}
	if version, ok := provenVersion(ctx, call.TenantID, call.AgentID); ok {
		subject.AgentVersionID, subject.VersionProven = version, true // the SVID's version
	}
	err := s.Guard.Check(ctx, subject)
	var killed *kill.DeniedError
	switch {
	case err == nil:
		return false, nil
	case errors.As(err, &killed):
		recordKill(ctx, killed.KillID) // the kill that matched, for the decision row
		if killed.Reason == kill.ReasonKillSwitch {
			return true, nil
		}
		return true, deny(killed.Reason) // killed_upstream or version_unproven
	default:
		return false, ErrDependency
	}
}

// InstallKillPoller registers the shared guard over poller as the gateway kill hook.
func InstallKillPoller(poller *kill.Poller) error {
	if poller == nil {
		return errNilHook
	}
	guard, err := kill.NewGuard(poller)
	if err != nil {
		return err
	}
	return RegisterKillPoller(SharedKillPoller{Guard: guard})
}

// runKill is the kill stage: the gateway runs it right after argument validation, so a
// killed caller is refused before the run taint, the first gate and every later guard, and never
// holds a call for approval (412 hitl_required), spends a pre-approval or an approval token, or
// reaches the peer-call, bundle or observe gates. The gateway runs it again after the hybrid guard
// (the re-check), so a kill seen while the call was in the later gates still stops it before
// observe and execute. (true, *DeniedError) denies 403 with that reason;
// (true, nil) denies 403 kill_switch; both are audited at stage kill and counted in
// toolgw_kill_hits_total. Any other error, and a *DeniedError with false, fails closed (503) with no
// row.
func (g *Gateway) runKill(ctx context.Context, hook KillPoller, call Call, rec AuditRecord) error {
	if version, ok := provenVersion(ctx, call.TenantID, call.AgentID); ok {
		rec.AgentVersionID = version // a kill row names the version the SVID proves
	}
	killed, err := hook.Denied(ctx, call)
	var reason *DeniedError
	switch {
	case killed && errors.As(err, &reason):
		g.metrics.kill() // a kill deny that names its own reason
		return g.denied(ctx, rec, reason)
	case err != nil:
		return ErrDependency
	case killed:
		g.metrics.kill()
		return g.denied(ctx, rec, deny(kill.ReasonKillSwitch))
	}
	return nil
}

// envKillPoller is the poller installKillFromEnv installed (nil: none, or the deny-all poller).
var envKillPoller atomic.Pointer[kill.Poller]

// RegisterKillPollerMetrics registers the env-installed kill poller's collectors
// (kill_snapshot_polls_total, kill_decisions_total, kill_snapshot_inline_polls_total,
// kill_snapshot_refreshers) on reg. With no registry, or no poller installed from the
// environment (agp.tools off, the deny-all poller), it does nothing.
func RegisterKillPollerMetrics(reg prometheus.Registerer) error {
	poller := envKillPoller.Load()
	if reg == nil || poller == nil {
		return nil
	}
	for _, c := range poller.Collectors() {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

type denyAllKill struct{}

func (denyAllKill) Denied(context.Context, Call) (bool, error) { return false, ErrKillNotConfigured }

func init() {
	if err := installKillFromEnv(os.Getenv); err != nil {
		slog.Default().Error("toolgw.kill_config_invalid", "deny_all", true, "reason", err.Error())
	}
}

// installKillFromEnv wires the kill hook from TOOLGW_KILL_*. With agp.tools off nothing is
// registered (no route exists). With it on, any missing or invalid setting installs the
// deny-all poller and returns the reason.
func installKillFromEnv(getenv func(string) string) error {
	if getenv("AGP_TOOLS_ENABLED") != "true" {
		return nil
	}
	poller, err := killPollerFromEnv(getenv)
	if err != nil {
		envKillPoller.Store(nil)
		if regErr := RegisterKillPoller(denyAllKill{}); regErr != nil {
			return regErr
		}
		return err
	}
	if err = InstallKillPoller(poller); err != nil {
		return err
	}
	envKillPoller.Store(poller)
	return nil
}

func killPollerFromEnv(getenv func(string) string) (*kill.Poller, error) {
	addr := getenv("TOOLGW_KILL_VALKEY_ADDR")
	password, err := CredentialFromEnv(getenv, "TOOLGW_KILL_VALKEY_PASSWORD")
	if err != nil {
		return nil, err
	}
	keyID, keyFile, dir := getenv("TOOLGW_KILL_KEY_ID"), getenv("TOOLGW_KILL_PUBLIC_KEY_FILE"), getenv("TOOLGW_KILL_FALLBACK_DIR")
	if addr == "" || password == "" || keyID == "" || keyFile == "" || dir == "" {
		return nil, errors.New("TOOLGW_KILL_VALKEY_ADDR, TOOLGW_KILL_VALKEY_PASSWORD, TOOLGW_KILL_KEY_ID, TOOLGW_KILL_PUBLIC_KEY_FILE and TOOLGW_KILL_FALLBACK_DIR are required")
	}
	ttl := kill.MaxTTL
	if raw := getenv("TOOLGW_KILL_TTL_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 1 || time.Duration(seconds)*time.Second > kill.MaxTTL {
			return nil, errors.New("TOOLGW_KILL_TTL_SECONDS must be an integer in 1..30")
		}
		ttl = time.Duration(seconds) * time.Second
	}
	var skew time.Duration
	if raw := getenv("TOOLGW_KILL_SKEW_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 1 || time.Duration(seconds)*time.Second > kill.MaxSkew {
			return nil, errors.New("TOOLGW_KILL_SKEW_SECONDS must be an integer in 1..30")
		}
		skew = time.Duration(seconds) * time.Second
	}
	pemBytes, err := os.ReadFile(keyFile) // #nosec G304 -- keyFile is an operator-set env var path, not request input
	if err != nil {
		return nil, errors.New("TOOLGW_KILL_PUBLIC_KEY_FILE is unreadable")
	}
	key, err := kill.ParsePublicKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{keyID: key})
	if err != nil {
		return nil, err
	}
	// the kill poller uses tool-gw's TOOLGW_VALKEY_* options and the shared client.
	opts, err := valkey.OptionsFromEnv(getenv, "TOOLGW_")
	if err != nil {
		return nil, err
	}
	vc, err := opts.Config(addr, password)
	if err != nil {
		return nil, err
	}
	client, err := valkey.Shared(vc)
	if err != nil {
		return nil, err
	}
	primary, err := kill.NewValkeyStoreWithClient(client)
	if err != nil {
		return nil, err
	}
	fallback, err := kill.NewFileStore(dir)
	if err != nil {
		return nil, err
	}
	// a background refresher per tenant keeps the snapshot current, so a call waits on no
	// network for kill state.
	return kill.NewPoller(kill.PollerConfig{Primary: primary, Fallback: fallback, Verifier: verifier, TTL: ttl, Skew: skew, Refresh: true})
}
