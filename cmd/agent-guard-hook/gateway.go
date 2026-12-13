package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// The four kinds of action a coding agent asks about. Each is one capability in the tenant's
// tool registry: <AGENT_GUARD_CAPABILITY_PREFIX>.<kind>, for example coding.shell.
const (
	kindShell = "shell"
	kindEdit  = "edit"
	kindFetch = "fetch"
	kindExec  = "exec"
)

// The verdicts agent-guard-hook reports.
const (
	decisionAllow    = "allow"
	decisionDeny     = "deny"
	decisionSteer    = "steer"
	decisionApproval = "require_approval"
)

// The gateway's 412 details (internal/exec/toolgw precondition_details.go and steer.go;
// main_test.go keeps these equal to the exported toolgw constants).
const (
	invokePath        = "/v1/tool-gateway/invoke"
	detailReason      = "reason"
	detailReasonSteer = "steer"
	detailReasonHITL  = "hitl_required"
	detailTool        = "tool"
	detailSteerReason = "steer_reason"
	detailArgsJSON    = "args_json"
	approvalsPath     = "/approvals/inbox"
	maxTokenBytes     = 16 << 10
	maxResponseBytes  = 1 << 20
	defaultTimeout    = 10 * time.Second
)

// action is what the agent is about to do, in adapter-neutral terms.
type action struct {
	Kind     string
	Target   string         // the command, path, URL or tool name
	Args     map[string]any // optional extra arguments (exec: the tool's input)
	Segments []segment
	// Session is the hook session the run is kept for: Claude Code session_id, Cursor
	// conversation_id, the generic request's session; "" when the event carries none.
	Session string
	// End marks an event that ends the session (Claude Code SessionEnd): its run is ended, nothing is asked.
	End bool
}

// segment is one declared piece of context the gateway weighs: the origin is user or tool_output; the gateway derives authority.
type segment struct {
	Origin string `json:"origin"`
	Text   string `json:"text"`
}

// alternative is the tool a steer names.
type alternative struct {
	Tool string          `json:"tool"`
	Kind string          `json:"kind,omitempty"` // set when the tool is one of the four hook capabilities
	Args json.RawMessage `json:"args,omitempty"` // the gateway's args_json, verbatim
}

// verdict is the gateway's answer in adapter-neutral terms.
type verdict struct {
	Decision    string
	Reason      string
	Alternative *alternative
	ApprovalURL string
	RequestID   string
	Warning     string // fail-open: shown to the user where the adapter's answer has room for it
}

// errUnreachable marks every failure that is not a gateway answer: transport errors, time-outs,
// 5xx, redirects and bodies that are not the contract. AGENT_GUARD_HOOK_FAIL_OPEN applies to these only.
var errUnreachable = errors.New("the tool gateway could not be reached")

// config is read once from the environment. The credentials are file paths; their contents are
// read per call and never logged or printed. The run the calls name is AGENT_GUARD_RUN_ID (a run the
// operator started and manages) or, with AGENT_GUARD_CONTROL_API_URL and AGENT_GUARD_CONTROL_API_TOKEN_FILE, the
// agent's own attached run, which agent-guard-hook starts and keeps in AGENT_GUARD_STATE_DIR (runs.go).
type config struct {
	invokeURL      string
	tokenFile      string
	tenantID       string
	agentID        string
	agentVersionID string
	runID          string
	// the agent's own runs.
	controlAPIURL    string // AGENT_GUARD_CONTROL_API_URL: where the agent starts its own run
	controlTokenFile string // AGENT_GUARD_CONTROL_API_TOKEN_FILE: the agent's JWT-SVID for the control-api audience
	relayBase        string // AGENT_GUARD_RUN_RELAY=1: the gateway origin whose run relay starts the agent's runs
	stateDir         string // AGENT_GUARD_STATE_DIR (or its default): the run state
	delegatedBy      string
	environment      string
	purpose          string
	prefix           string
	toolVersion      int
	policyBundle     string
	policyVersion    string
	policyDigest     string
	consoleURL       string
	timeout          time.Duration
	failOpen         bool
}

// configError names the variable at fault and never repeats its value.
type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		environment: getenv("AGENT_GUARD_ENVIRONMENT"), purpose: orDefault(getenv("AGENT_GUARD_PURPOSE"), "coding.agent"),
		prefix:       orDefault(getenv("AGENT_GUARD_CAPABILITY_PREFIX"), "coding"),
		policyBundle: orDefault(getenv("AGENT_GUARD_POLICY_BUNDLE_ID"), "agent-guard-hook"), policyVersion: orDefault(getenv("AGENT_GUARD_POLICY_VERSION"), "1"),
		policyDigest: orDefault(getenv("AGENT_GUARD_POLICY_DIGEST"), "unpinned"),
		toolVersion:  1, timeout: defaultTimeout, failOpen: getenv("AGENT_GUARD_HOOK_FAIL_OPEN") == "1",
	}
	base, err := serviceURL(getenv("AGENT_GUARD_GATEWAY_URL"), "AGENT_GUARD_GATEWAY_URL", true)
	if err != nil {
		return c, err
	}
	c.invokeURL = strings.TrimSuffix(strings.TrimSuffix(base, invokePath), "/") + invokePath
	if c.tokenFile = getenv("AGENT_GUARD_AGENT_TOKEN_FILE"); c.tokenFile == "" {
		return c, &configError{"AGENT_GUARD_AGENT_TOKEN_FILE is required"}
	}
	for _, v := range []struct {
		name string
		dst  *string
	}{{"AGENT_GUARD_TENANT_ID", &c.tenantID}, {"AGENT_GUARD_AGENT_ID", &c.agentID}, {"AGENT_GUARD_AGENT_VERSION_ID", &c.agentVersionID}} {
		*v.dst = getenv(v.name)
		if !types.Valid(*v.dst) {
			return c, &configError{v.name + " is required and must be a lowercase UUIDv7"}
		}
	}
	// AGENT_GUARD_RUN_ID names a run the operator manages; otherwise agent-guard-hook starts its own on control-api,
	// or (AGENT_GUARD_RUN_RELAY=1) through the Tool Gateway's run relay.
	rawControl, controlToken, relay := getenv("AGENT_GUARD_CONTROL_API_URL"), getenv("AGENT_GUARD_CONTROL_API_TOKEN_FILE"), getenv("AGENT_GUARD_RUN_RELAY")
	switch {
	case relay != "" && relay != "1":
		return c, &configError{"AGENT_GUARD_RUN_RELAY must be 1 or unset"}
	case relay == "1" && (getenv("AGENT_GUARD_RUN_ID") != "" || rawControl != "" || controlToken != ""):
		return c, &configError{"AGENT_GUARD_RUN_RELAY is exclusive with AGENT_GUARD_RUN_ID and AGENT_GUARD_CONTROL_API_URL: set one"}
	case relay == "1" && c.failOpen:
		// the relay is hosted only, where fail-open is forbidden; refused here, not only in the guide.
		return c, &configError{"AGENT_GUARD_RUN_RELAY=1 is never fail-open: unset AGENT_GUARD_HOOK_FAIL_OPEN"}
	}
	switch c.runID = getenv("AGENT_GUARD_RUN_ID"); {
	case c.runID != "":
		if !types.Valid(c.runID) {
			return c, &configError{"AGENT_GUARD_RUN_ID must be a lowercase UUIDv7"}
		}
		if rawControl != "" || controlToken != "" {
			return c, &configError{"AGENT_GUARD_RUN_ID and AGENT_GUARD_CONTROL_API_URL are exclusive: set one"}
		}
	case relay == "1":
		c.relayBase = strings.TrimSuffix(c.invokeURL, invokePath)
		if c.stateDir, err = stateDirectory(getenv); err != nil {
			return c, err
		}
	case rawControl == "" && controlToken == "":
		return c, &configError{"AGENT_GUARD_RUN_ID, AGENT_GUARD_RUN_RELAY=1, or AGENT_GUARD_CONTROL_API_URL with AGENT_GUARD_CONTROL_API_TOKEN_FILE, is required"}
	default:
		if c.controlAPIURL, err = serviceURL(rawControl, "AGENT_GUARD_CONTROL_API_URL", false); err != nil {
			return c, err
		}
		if c.controlTokenFile = controlToken; c.controlTokenFile == "" {
			return c, &configError{"AGENT_GUARD_CONTROL_API_TOKEN_FILE is required with AGENT_GUARD_CONTROL_API_URL"}
		}
		if c.stateDir, err = stateDirectory(getenv); err != nil {
			return c, err
		}
	}
	if c.delegatedBy = getenv("AGENT_GUARD_DELEGATED_BY"); c.delegatedBy != "" && !types.Valid(c.delegatedBy) {
		return c, &configError{"AGENT_GUARD_DELEGATED_BY must be a lowercase UUIDv7"}
	}
	if c.environment == "" {
		return c, &configError{"AGENT_GUARD_ENVIRONMENT is required"}
	}
	if !capabilityPart(c.prefix) {
		return c, &configError{"AGENT_GUARD_CAPABILITY_PREFIX must be a dotted lowercase capability prefix"}
	}
	if raw := getenv("AGENT_GUARD_TOOL_VERSION"); raw != "" {
		if c.toolVersion, err = strconv.Atoi(raw); err != nil || c.toolVersion < 1 || strconv.Itoa(c.toolVersion) != raw {
			return c, &configError{"AGENT_GUARD_TOOL_VERSION must be a whole number from 1"}
		}
	}
	if raw := getenv("AGENT_GUARD_HOOK_TIMEOUT_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 1 || seconds > 60 || strconv.Itoa(seconds) != raw {
			return c, &configError{"AGENT_GUARD_HOOK_TIMEOUT_SECONDS must be a whole number from 1 to 60"}
		}
		c.timeout = time.Duration(seconds) * time.Second
	}
	if raw := getenv("AGENT_GUARD_CONSOLE_URL"); raw != "" {
		if c.consoleURL, err = serviceURL(raw, "AGENT_GUARD_CONSOLE_URL", false); err != nil {
			return c, err
		}
	}
	return c, nil
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// capabilityPart is the capability grammar's prefix: dotted lowercase segments.
func capabilityPart(s string) bool {
	if s == "" {
		return false
	}
	for _, seg := range strings.Split(s, ".") {
		if seg == "" || seg[0] < 'a' || seg[0] > 'z' {
			return false
		}
		for _, r := range seg {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
				return false
			}
		}
	}
	return true
}

// serviceURL accepts https://host[:port][/path], or http:// for a loopback host only. allowInvoke
// lets the gateway URL name the invoke path itself.
func serviceURL(raw, name string, allowInvoke bool) (string, error) {
	if raw == "" {
		return "", &configError{name + " is required"}
	}
	u, err := url.Parse(raw)
	bad := err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != ""
	if !bad {
		path := strings.TrimSuffix(u.Path, "/")
		bad = path != "" && !(allowInvoke && path == invokePath)
	}
	if !bad {
		switch u.Scheme {
		case "https":
		case "http":
			bad = !loopback(u.Hostname())
		default:
			bad = true
		}
	}
	if bad {
		return "", &configError{name + " must be https://host[:port] (http only for a loopback host), with no user, path, query or fragment"}
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// readToken reads the agent's bearer credential (a JWT-SVID for the Tool Gateway audience).
// The file must be a regular file that only its owner can read or write (no FIFO that blocks the
// hook past its time-out, no group or other access).
func readToken(path string) (string, error) {
	return readTokenFile(path, "AGENT_GUARD_AGENT_TOKEN_FILE")
}

// readTokenFile is readToken for the file named by variable name; the messages name the variable and
// never the content.
func readTokenFile(path, name string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", &configError{name + " must be a regular file with mode 0600 or stricter"}
	}
	f, err := os.Open(path) // #nosec G304 G703 -- the operator's own setting, not event input
	if err != nil {
		return "", &configError{name + " cannot be read"}
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	token := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > maxTokenBytes || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", &configError{name + " must hold one bearer token"}
	}
	return token, nil
}

// envelope mirrors ActionEnvelopeV1 as the attach SDKs send it (sdks/python agp_attach/envelope.py).
type envelope struct {
	Version         string            `json:"version"`
	ActionID        string            `json:"action_id"`
	TenantID        string            `json:"tenant_id"`
	Principal       principalRef      `json:"principal"`
	DelegationChain []principalRef    `json:"delegation_chain"`
	Purpose         string            `json:"purpose"`
	Capability      string            `json:"capability"`
	Resource        resourceRef       `json:"resource"`
	Environment     string            `json:"environment"`
	Classification  []string          `json:"classification"`
	Labels          map[string]string `json:"labels"`
	Risk            riskRef           `json:"risk"`
	Policy          policyRef         `json:"policy"`
	Trace           traceRef          `json:"trace"`
	OccurredAt      string            `json:"occurred_at"`
	IdempotencyKey  string            `json:"idempotency_key"`
}

type principalRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}
type resourceRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
type riskRef struct {
	Level string `json:"level"`
	Score int    `json:"score"`
}
type policyRef struct {
	BundleID string `json:"bundle_id"`
	Version  string `json:"version"`
	Digest   string `json:"digest"`
}
type traceRef struct {
	TraceID string `json:"trace_id"`
	SpanID  string `json:"span_id"`
}

// gatewayArguments is the capability's arguments: the target under the kind's key, plus the
// caller's extra arguments under "args" when there are any.
func gatewayArguments(a action) map[string]any {
	key := map[string]string{kindShell: "command", kindEdit: "path", kindFetch: "url", kindExec: "tool"}[a.Kind]
	out := map[string]any{key: a.Target}
	if len(a.Args) > 0 {
		out["args"] = a.Args
	}
	return out
}

// buildInvocation is the dry-run invoke body: the gateway decides (policy, risk, holds, audit)
// and runs nothing; the agent runs the action itself once the answer is allow.
func buildInvocation(c config, adapter string, a action) (body []byte, actionID string, err error) {
	if actionID, err = types.NewUUIDv7(); err != nil {
		return nil, "", err
	}
	resourceID, err := types.NewUUIDv7()
	if err != nil {
		return nil, "", err
	}
	var trace [24]byte
	if _, err = rand.Read(trace[:]); err != nil {
		return nil, "", err
	}
	trace[0], trace[16] = trace[0]|1, trace[16]|1 // never all zeros
	env := envelope{
		Version: "1", ActionID: actionID, TenantID: c.tenantID,
		Principal:       principalRef{c.agentID, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT.String()},
		DelegationChain: []principalRef{},
		Purpose:         c.purpose, Capability: c.prefix + "." + a.Kind,
		Resource:    resourceRef{"tool", resourceID},
		Environment: c.environment, Classification: []string{"INTERNAL"},
		Labels:     map[string]string{"agent_run_id": c.runID, "agent_version_id": c.agentVersionID, "hook": adapter},
		Risk:       riskRef{platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW.String(), 0},
		Policy:     policyRef{c.policyBundle, c.policyVersion, c.policyDigest},
		Trace:      traceRef{hex.EncodeToString(trace[:16]), hex.EncodeToString(trace[16:])},
		OccurredAt: time.Now().UTC().Format(time.RFC3339Nano), IdempotencyKey: actionID,
	}
	if c.delegatedBy != "" {
		env.DelegationChain = []principalRef{{c.delegatedBy, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER.String()}}
	}
	rawEnvelope, err := json.Marshal(env)
	if err != nil {
		return nil, "", err
	}
	if _, err = contracts.ParseActionEnvelopeJSON(rawEnvelope); err != nil {
		return nil, "", &configError{"the action envelope is not valid (check AGENT_GUARD_ENVIRONMENT, AGENT_GUARD_PURPOSE and the AGENT_GUARD_POLICY_* values)"}
	}
	arguments := gatewayArguments(a)
	invocation := map[string]any{
		"envelope": json.RawMessage(rawEnvelope), "tool_version": c.toolVersion, "arguments": arguments, "dry_run": true,
	}
	if len(a.Segments) > 0 {
		invocation["segments"] = a.Segments
		invocation["intent"] = map[string]any{"tool": c.prefix + "." + a.Kind, "arguments": arguments}
	}
	body, err = json.Marshal(invocation)
	return body, actionID, err
}

// ask sends one dry-run invocation and maps the answer. The error is a *configError (block, always)
// or wraps errUnreachable (block unless AGENT_GUARD_HOOK_FAIL_OPEN=1).
func ask(ctx context.Context, client *http.Client, c config, adapter string, a action) (verdict, error) {
	token, err := readToken(c.tokenFile)
	if err != nil {
		return verdict{}, err
	}
	body, actionID, err := buildInvocation(c, adapter, a)
	if err != nil {
		var ce *configError
		if errors.As(err, &ce) {
			return verdict{}, err
		}
		return verdict{}, fmt.Errorf("%w: %v", errUnreachable, err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.invokeURL, bytes.NewReader(body))
	if err != nil {
		return verdict{}, fmt.Errorf("%w: request", errUnreachable)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return verdict{}, fmt.Errorf("%w: transport", errUnreachable) // the error text may carry the URL; it is not repeated
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return verdict{}, fmt.Errorf("%w: unreadable answer", errUnreachable)
	}
	return answer(c, resp.StatusCode, resp.Header.Get("Content-Type"), raw, actionID)
}

// answer maps the gateway's status and body to a verdict. A 200 is an allow only when it is the
// gateway's dry-run answer to this action; any other 2xx and every 4xx is a block (an answer,
// which AGENT_GUARD_HOOK_FAIL_OPEN never lifts). Only 1xx, 3xx and 5xx are errUnreachable.
func answer(c config, status int, contentType string, raw []byte, actionID string) (verdict, error) {
	if status >= 200 && status < 300 {
		var ok struct {
			RequestID string `json:"request_id"`
			ActionID  string `json:"action_id"`
			DryRun    *bool  `json:"dry_run"`
			Decision  string `json:"decision"`
		}
		mediaType, _, _ := strings.Cut(contentType, ";")
		if status != http.StatusOK || !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") ||
			json.Unmarshal(raw, &ok) != nil || ok.DryRun == nil || !*ok.DryRun || ok.Decision != decisionAllow ||
			!types.Valid(ok.RequestID) || ok.ActionID != actionID {
			return blocked("the tool gateway's answer is not a dry-run allow of this action"), nil
		}
		return verdict{Decision: decisionAllow, RequestID: ok.RequestID}, nil
	}
	if status >= 500 || status < 400 {
		return verdict{}, fmt.Errorf("%w: status %d", errUnreachable, status)
	}
	// A 4xx refuses this caller whatever its body says; a valid ErrorV1 only refines the reason.
	e, err := contracts.ParseErrorJSON(raw)
	if err != nil {
		return blocked("refused (HTTP " + strconv.Itoa(status) + ") with an answer that is not the tool gateway's ErrorV1"), nil
	}
	v := verdict{Decision: decisionDeny, RequestID: e.GetRequestId()}
	switch status {
	case http.StatusForbidden:
		v.Reason = "denied by policy"
	case http.StatusPreconditionFailed:
		details := detailMap(e.GetDetails())
		switch details[detailReason] {
		case detailReasonSteer:
			v.Decision, v.Reason = decisionSteer, details[detailSteerReason]
			v.Alternative = &alternative{Tool: details[detailTool]}
			if kind, found := strings.CutPrefix(v.Alternative.Tool, c.prefix+"."); found && knownKind(kind) {
				v.Alternative.Kind = kind
			}
			if args := strings.TrimSpace(details[detailArgsJSON]); strings.HasPrefix(args, "{") && json.Valid([]byte(args)) {
				v.Alternative.Args = json.RawMessage(args)
			}
		case detailReasonHITL:
			v.Decision, v.Reason = decisionApproval, "a person must approve this action"
			if c.consoleURL != "" {
				v.ApprovalURL = c.consoleURL + approvalsPath
			}
		case "":
			v.Reason = "held by the platform (failed precondition)"
		default:
			v.Reason = "held: " + details[detailReason]
		}
	case http.StatusUnauthorized:
		v.Reason = "the tool gateway rejected the agent's credential"
	case http.StatusNotFound:
		v.Reason = "the tool gateway does not know this tenant or has no tool pack for it"
	case http.StatusBadRequest:
		v.Reason = "the tool gateway refused the request as invalid (check the capability's argument schema)"
	case http.StatusTooManyRequests:
		v.Reason = "rate limited by the tool gateway; try again later"
	default:
		v.Reason = "refused by the tool gateway (HTTP " + strconv.Itoa(status) + ")"
	}
	return v, nil
}

func knownKind(kind string) bool {
	return kind == kindShell || kind == kindEdit || kind == kindFetch || kind == kindExec
}

// detailMap splits each "key=value" detail on the first "="; the first entry of a key wins.
func detailMap(details []string) map[string]string {
	out := map[string]string{}
	for _, d := range details {
		if key, value, ok := strings.Cut(d, "="); ok {
			if _, seen := out[key]; !seen {
				out[key] = value
			}
		}
	}
	return out
}

// newHTTPClient never follows a redirect: the bearer token goes to the configured origin only.
func newHTTPClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
