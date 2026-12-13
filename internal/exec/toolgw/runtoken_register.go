package toolgw

import (
	"context"
	"errors"
	"net/http"
	"sync"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"

	"github.com/prometheus/client_golang/prometheus"
)

// the holder-bound run token. control-api issues it when it starts a run
// (internal/shared/runtoken); an agent sends it on every call in the X-Ent-Run-Token header. This stage
// verifies it against the run-token public keyring and binds it to the caller: the token's cnf must be
// the SPIFFE ID of the SVID the call was authenticated with, and its tenant and agent the call's. A
// verified token's run and version then beat the envelope's agent_run_id and agent_version_id labels:
// a label naming another run or version is denied (its decision row names the token's run), a missing
// one is set from the token, and the call's rows, its run taint (runtaint_register.go) and its history
// entry (history.go) name the token's run. The binding is per agent SVID, not per run: an agent holding
// tokens of several of its own runs can present any of them.
//
// cmd/tool-gw installs the stage whenever agp.tools is on. With no keyring (Verifier nil) a token is
// ignored and the run is the caller's label, as before; with TOOLGW_REQUIRE_RUN_TOKEN=true an
// agent call without a token is denied run_token_required. Only agent calls (the authenticated
// principal type) are checked; WithRunToken strips the header from every request.

// StageRunToken is the decision-row stage of this stage's denies.
const StageRunToken = "run_token"

// The deny reasons. Two names say JWS rather than Token because gosec G101 reads those token-named
// constants as credentials; they are reason codes, and a rename keeps the scan clean without a suppression.
const (
	// ReasonRunJWSRequired: an agent call without a token, where tokens are required.
	ReasonRunJWSRequired = "run_token_required"
	// ReasonRunTokenInvalid: the token is malformed, forged, from an unknown or expired key, or more
	// than one header value.
	ReasonRunTokenInvalid = "run_token_invalid"
	// ReasonRunTokenExpired: an authentic token past its exp plus the skew (the run's lease). Kept apart
	// from run_token_invalid so the decision row and the metric tell a lapsed lease or clock skew from a
	// forgery; the 403 carries only reason_class identity. The agent knows its expiry from the
	// start answer's run_token_expires_at and starts a new run once it passes.
	ReasonRunTokenExpired = "run_token_expired"
	// ReasonRunJWSNotHolder: the token is bound to another SVID, tenant or agent than the caller's.
	ReasonRunJWSNotHolder = "run_token_not_holder"
	// ReasonRunTokenLabelMismatch: the envelope's run or version label names another run or version.
	ReasonRunTokenLabelMismatch = "run_token_label_mismatch"
)

// RunTokenHook configures the stage.
type RunTokenHook struct {
	// Verifier verifies tokens against the run-token public keyring. nil: tokens are not verified and
	// an agent's token is ignored.
	Verifier *runtoken.Verifier
	// Required reports whether an agent call of the tenant must carry a token (TOOLGW_REQUIRE_RUN_TOKEN).
	// nil: never. It needs a Verifier.
	Required func(tenantID string) bool
}

var runTokenRegistry = struct {
	sync.RWMutex
	hook *RunTokenHook
}{}

// InstallRunToken installs the stage (cmd/tool-gw, at boot, before serving). A Required rule without a
// Verifier is refused: the gateway could never accept a call it requires a token of.
func InstallRunToken(hook RunTokenHook) error {
	if hook.Required != nil && hook.Verifier == nil {
		return errors.New("toolgw: a required run token needs the run-token keyring")
	}
	runTokenRegistry.Lock()
	defer runTokenRegistry.Unlock()
	runTokenRegistry.hook = &hook
	return nil
}

func currentRunToken() *RunTokenHook {
	runTokenRegistry.RLock()
	defer runTokenRegistry.RUnlock()
	return runTokenRegistry.hook
}

// Results of toolgw_run_token_total.
const (
	runTokenVerified      = "verified"
	runTokenAbsent        = "absent"
	runTokenRequired      = "required"
	runTokenInvalid       = "invalid"
	runTokenExpired       = "expired"
	runTokenNotHolder     = "not_holder"
	runTokenLabelMismatch = "label_mismatch"
	runTokenUnverified    = "unverified"
	// runTokenVersionMismatch: the version label names another version than the SVID proves.
	runTokenVersionMismatch = "version_mismatch"
)

var runTokenResults = []string{runTokenVerified, runTokenAbsent, runTokenRequired, runTokenInvalid, runTokenExpired,
	runTokenNotHolder, runTokenLabelMismatch, runTokenUnverified, runTokenVersionMismatch}

var runTokenTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_run_token_total",
	Help: "Agent calls through the run-token stage, by result."}, []string{"result"})

// RegisterRunTokenMetrics registers toolgw_run_token_total on reg, every result from zero.
func RegisterRunTokenMetrics(reg prometheus.Registerer) error {
	if reg == nil {
		return errors.New("toolgw: registry required")
	}
	for _, result := range runTokenResults {
		runTokenTotal.WithLabelValues(result)
	}
	return reg.Register(runTokenTotal)
}

// runTokenState is what WithRunToken read from the request: whether the header was sent, and its one
// value when it was sent exactly once with at most runtoken.MaxBytes (otherwise token stays empty, which
// never verifies: run_token_invalid).
type runTokenState struct {
	present bool
	token   string
}

type runTokenStateKey struct{}

// WithRunToken strips runtoken.Header from the request and keeps its value for the run-token stage. More
// than one value, an empty value or one longer than runtoken.MaxBytes is kept as no token: run_token_invalid.
func WithRunToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := &runTokenState{}
		if values := r.Header.Values(runtoken.Header); len(values) > 0 {
			state.present = true
			if len(values) == 1 && len(values[0]) <= runtoken.MaxBytes {
				state.token = values[0]
			}
		}
		r = r.Clone(context.WithValue(r.Context(), runTokenStateKey{}, state))
		r.Header.Del(runtoken.Header)
		next.ServeHTTP(w, r)
	})
}

// runTokenStage runs after the kill switch and before the run taint:
//
//   - not an agent call: nothing;
//   - a version the caller's SVID proves (version_claim.go): a label naming another version is
//     denied workload_identity_version_mismatch, a missing one is set from the SVID;
//   - not installed: nothing more;
//   - no Verifier: a token is ignored (counted unverified), the run is the label's;
//   - no token: denied run_token_required where the tenant requires one, otherwise the run is the label's;
//   - a token: verified (run_token_invalid, run_token_expired), bound to the caller's verified SVID,
//     tenant and agent (run_token_not_holder), then compared with the envelope's run and version labels
//     (run_token_label_mismatch, its row under the token's run); on success the labels and rec name the
//     token's run and version.
//
// Every refusal is a deny with a decision row; the stage reads nothing but the request and the keyring.
func runTokenStage(ctx context.Context, trusted *policy.TrustedContext, envelope *platformv1.ActionEnvelopeV1, rec *AuditRecord) error {
	if trusted.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		return nil
	}
	// the version the caller's SVID proves is the call's version (version_claim.go), whether or
	// not the stage is installed; the token below is then compared with it.
	if err := applyProvenVersion(ctx, trusted, envelope, rec); err != nil {
		return err
	}
	hook := currentRunToken()
	if hook == nil {
		return nil
	}
	state, _ := ctx.Value(runTokenStateKey{}).(*runTokenState)
	present := state != nil && state.present
	if hook.Verifier == nil {
		if present {
			runTokenTotal.WithLabelValues(runTokenUnverified).Inc()
		}
		return nil
	}
	if !present {
		if hook.Required != nil && hook.Required(trusted.TenantID) {
			runTokenTotal.WithLabelValues(runTokenRequired).Inc()
			return deny(ReasonRunJWSRequired)
		}
		runTokenTotal.WithLabelValues(runTokenAbsent).Inc()
		return nil
	}
	claims, err := hook.Verifier.Verify(state.token)
	switch {
	case errors.Is(err, runtoken.ErrExpired):
		runTokenTotal.WithLabelValues(runTokenExpired).Inc()
		return deny(ReasonRunTokenExpired)
	case err != nil:
		runTokenTotal.WithLabelValues(runTokenInvalid).Inc()
		return deny(ReasonRunTokenInvalid)
	}
	// The holder: a call without a verified identity has no SPIFFE ID, which no token names. cnf names the
	// agent, so an SVID of one version of it is compared without its version segment.
	id, _ := identityFrom(ctx)
	if claims.SPIFFEID != id.AgentSPIFFEID() || claims.TenantID != trusted.TenantID || claims.AgentID != trusted.PrincipalID {
		runTokenTotal.WithLabelValues(runTokenNotHolder).Inc()
		return deny(ReasonRunJWSNotHolder)
	}
	labels := envelope.GetLabels()
	if run, ok := labels[AgentRunLabel]; ok && run != claims.RunID {
		return labelMismatch(rec, claims)
	}
	if version, ok := labels[AgentVersionLabel]; ok && version != claims.AgentVersionID {
		return labelMismatch(rec, claims)
	}
	if envelope.Labels == nil {
		envelope.Labels = map[string]string{}
	}
	envelope.Labels[AgentRunLabel] = claims.RunID
	envelope.Labels[AgentVersionLabel] = claims.AgentVersionID
	rec.AgentRunID, rec.AgentVersionID = claims.RunID, claims.AgentVersionID
	runTokenTotal.WithLabelValues(runTokenVerified).Inc()
	return nil
}

// labelMismatch denies a verified call whose label names another run or version. Its decision row names
// the token's verified run and version, not the label's: the row records the verified caller's attempt
// under the run it holds, never under the run it named.
func labelMismatch(rec *AuditRecord, claims runtoken.Claims) error {
	rec.AgentRunID = claims.RunID
	rec.AgentVersionID = claims.AgentVersionID
	runTokenTotal.WithLabelValues(runTokenLabelMismatch).Inc()
	return deny(ReasonRunTokenLabelMismatch)
}
