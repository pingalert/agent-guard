package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kernel"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"gopkg.in/yaml.v3"
)

// fakeGateway answers every completion.
type fakeGateway struct{ calls int }

func (f *fakeGateway) Complete(context.Context, modelgw.ModelRequest) (modelgw.ModelResponse, error) {
	f.calls++
	return modelgw.ModelResponse{}, nil
}

func extprocDeps(t *testing.T, flag, pack bool) (*deps, *entDriver) {
	t.Helper()
	install := kernel.Entitlements{}
	if pack {
		install[modelgw.PackID] = kernel.PackEnabled
	}
	resolved, filtered, err := resolveInstall(install, false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	db, ents := fakeEntDB(t)
	return &deps{cfg: config{extprocEnabled: flag, environment: "staging"}, roles: fixedRoles{doc: testRoles}, resolved: resolved, install: filtered,
		db: db, ents: entitlement.NewPostgres(db, nil, nil, filtered), gateway: &fakeGateway{},
		sessions: newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops")), killChecker: noKills{}}, ents
}

// extprocClient serves srv over bufconn.
func extprocClient(t *testing.T, srv *grpc.Server) extprocv3.ExternalProcessorClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); srv.Stop() })
	return extprocv3.NewExternalProcessorClient(conn)
}

func extprocHeaders(cookie string) *extprocv3.ProcessingRequest {
	pairs := [][2]string{{":method", "POST"}, {":path", "/api/v1/model-gateway/completions"}, {":scheme", "http"},
		{":authority", "envoy-ai-gw"}, {"content-type", "application/json"}}
	if cookie != "" {
		pairs = append(pairs, [2]string{"cookie", sessionCookie + "=" + cookie})
	}
	hm := &corev3.HeaderMap{}
	for _, p := range pairs {
		hm.Headers = append(hm.Headers, &corev3.HeaderValue{Key: p[0], RawValue: []byte(p[1])})
	}
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hm}}}
}

// firstReply sends the header phase and returns the first reply (or the stream error).
func firstReply(t *testing.T, c extprocv3.ExternalProcessorClient, msg *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	t.Helper()
	stream, err := c.Process(context.Background())
	if err != nil {
		return nil, err
	}
	if err := stream.Send(msg); err != nil && err != io.EOF {
		return nil, err
	}
	resp, err := stream.Recv()
	_ = stream.CloseSend()
	return resp, err
}

// TestExtProcListenerRegistersOnlyWithPack: the ExternalProcessor service exists only with the
// flag on AND exec.modelgw enabled at install; otherwise every call is Unimplemented.
func TestExtProcListenerRegistersOnlyWithPack(t *testing.T) {
	for _, tc := range []struct {
		flag, pack, registered bool
	}{{false, false, false}, {true, false, false}, {false, true, false}, {true, true, true}} {
		d, _ := extprocDeps(t, tc.flag, tc.pack)
		srv, registered, err := newExtprocServer(d)
		if err != nil {
			t.Fatal(err)
		}
		if (registered != nil) != tc.registered {
			t.Fatalf("flag=%v pack=%v registered=%v", tc.flag, tc.pack, registered != nil)
		}
		_, err = firstReply(t, extprocClient(t, srv), extprocHeaders(sessionA))
		if !tc.registered && status.Code(err) != codes.Unimplemented {
			t.Fatalf("flag=%v pack=%v: %v, want Unimplemented", tc.flag, tc.pack, err)
		}
		if tc.registered && err != nil {
			t.Fatalf("registered server failed: %v", err)
		}
	}
}

// TestExtProcUnauthenticatedDenied: without a session (or with a session whose tenant has
// exec.modelgw off, or a bearer) ext_proc denies with an immediate response; a live session
// on an entitled tenant passes the header phase (gRPC round trip).
func TestExtProcUnauthenticatedDenied(t *testing.T) {
	d, ents := extprocDeps(t, true, true)
	srv, _, err := newExtprocServer(d)
	if err != nil {
		t.Fatal(err)
	}
	c := extprocClient(t, srv)
	denied := func(name string, msg *extprocv3.ProcessingRequest) {
		resp, err := firstReply(t, c, msg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ir := resp.GetImmediateResponse()
		if ir == nil || ir.GetStatus().GetCode() < 400 {
			t.Fatalf("%s not denied: %v", name, resp)
		}
	}
	denied("no session", extprocHeaders(""))
	denied("unknown session", extprocHeaders("forged"))
	denied("pack off for the tenant", extprocHeaders(sessionA))
	bearer := extprocHeaders(sessionA)
	bearer.GetRequestHeaders().Headers.Headers = append(bearer.GetRequestHeaders().Headers.Headers,
		&corev3.HeaderValue{Key: "authorization", RawValue: []byte("Bearer x")})
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	denied("service bearer", bearer)
	resp, err := firstReply(t, c, extprocHeaders(sessionA))
	if err != nil {
		t.Fatal(err)
	}
	if ir := resp.GetImmediateResponse(); ir != nil && (ir.GetStatus().GetCode() == 401 || ir.GetStatus().GetCode() == 403) {
		t.Fatalf("authenticated entitled session denied: %v", resp)
	}
}

// TestExtProcRefusesNonEnvoy (render): with exec.models.envoy.enabled, the control-api
// NetworkPolicy admits port 9002 only from podSelector {app: envoy-ai-gw}, and the Envoy
// Deployment's pod template carries exactly that label (R1-A). Without the flag no 9002 rule
// renders.
func TestExtProcRefusesNonEnvoy(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not on PATH (the evidence run provides the pinned Helm 4.3.0)")
	}
	chart := filepath.Join(t.TempDir(), "platform")
	if out, err := exec.Command("cp", "-R", filepath.Join("..", "..", "deploy", "helm", "platform"), chart).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v %s", err, out)
	}
	render := func(enabled bool) []map[string]any {
		t.Helper()
		frag := filepath.Join(chart, "values-fragments", "envoy-ai-gw.yaml")
		raw, err := os.ReadFile(frag)
		if err != nil {
			t.Fatal(err)
		}
		on := strings.Replace(string(raw), "      enabled: false", "      enabled: "+strconv.FormatBool(enabled), 1)
		on = strings.Replace(on, "      enabled: true", "      enabled: "+strconv.FormatBool(enabled), 1)
		if err := os.WriteFile(frag, []byte(on), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(helm, "template", "platform", chart, "-f", filepath.Join(chart, "values-dedicated.yaml"), "--namespace", "platform").CombinedOutput()
		if err != nil {
			t.Fatalf("helm template: %v %s", err, out)
		}
		var docs []map[string]any
		for _, part := range strings.Split(string(out), "\n---") {
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(part), &doc); err == nil && doc != nil {
				docs = append(docs, doc)
			}
		}
		return docs
	}
	find := func(docs []map[string]any, kind, name string) map[string]any {
		for _, d := range docs {
			md, _ := d["metadata"].(map[string]any)
			if d["kind"] == kind && md["name"] == name {
				return d
			}
		}
		return nil
	}
	extprocRules := func(policy map[string]any) []map[string]any {
		var out []map[string]any
		spec, _ := policy["spec"].(map[string]any)
		ingress, _ := spec["ingress"].([]any)
		for _, r := range ingress {
			rule, _ := r.(map[string]any)
			ports, _ := rule["ports"].([]any)
			for _, p := range ports {
				if pm, _ := p.(map[string]any); fmt.Sprint(pm["port"]) == "9002" {
					out = append(out, rule)
				}
			}
		}
		return out
	}
	docs := render(true)
	policy := find(docs, "NetworkPolicy", "control-api")
	if policy == nil {
		t.Fatal("control-api NetworkPolicy missing")
	}
	rules := extprocRules(policy)
	if len(rules) != 1 {
		t.Fatalf("9002 ingress rules = %v", rules)
	}
	from, _ := rules[0]["from"].([]any)
	if len(from) != 1 {
		t.Fatalf("9002 peers = %v", from)
	}
	peer, _ := from[0].(map[string]any)
	sel, _ := peer["podSelector"].(map[string]any)
	labels, _ := sel["matchLabels"].(map[string]any)
	if len(peer) != 1 || len(labels) != 1 || labels["app"] != "envoy-ai-gw" {
		t.Fatalf("9002 peer = %v (must be exactly podSelector app: envoy-ai-gw, same namespace)", peer)
	}
	envoy := find(docs, "Deployment", "envoy-ai-gw")
	if envoy == nil {
		t.Fatal("envoy-ai-gw Deployment not rendered with the flag on")
	}
	tmplLabels := envoy["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)
	if tmplLabels["app"] != "envoy-ai-gw" {
		t.Fatalf("Envoy pod-template labels %v do not match the policy selector", tmplLabels)
	}
	if rules := extprocRules(find(render(false), "NetworkPolicy", "control-api")); len(rules) != 0 {
		t.Fatalf("flag off still admits 9002: %v", rules)
	}
}

// stubGate is a loginGate with a fixed answer that records the refusals it audits.
type stubGate struct {
	refuse   bool
	err      error
	recorded int
}

func (g *stubGate) Deprovisioned(context.Context, identity.Session) (bool, string, error) {
	return g.refuse, "user_name", g.err
}

func (g *stubGate) RecordRefusal(context.Context, identity.Session, string) error {
	g.recorded++
	return nil
}

// TestExtProcAppliesTheSCIMLoginGate: with SCIM enabled, ext_proc's session resolution
// passes the same login gate as the HTTP chain: a deprovisioned principal's live session is
// refused (deleted, audited), a gate that cannot decide refuses, and an active principal passes.
func TestExtProcAppliesTheSCIMLoginGate(t *testing.T) {
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/model-gateway/completions", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
		return r
	}
	for _, tc := range []struct {
		name     string
		gate     *stubGate
		wantErr  bool
		wantGone bool
		recorded int
	}{
		{"active principal passes", &stubGate{}, false, false, 0},
		{"deprovisioned principal refused", &stubGate{refuse: true}, true, true, 1},
		{"gate error refuses and keeps the session", &stubGate{err: errors.New("db down")}, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, ents := extprocDeps(t, true, true)
			ents.set(tenantA, string(modelgw.PackID), "enabled")
			d.cfg.scimEnabled = true
			d.scimGate = tc.gate
			tenant, err := d.extprocAuthenticator()(request())
			if (err != nil) != tc.wantErr || (err == nil && tenant != tenantA) {
				t.Fatalf("authenticator = %q, %v; want error=%v", tenant, err, tc.wantErr)
			}
			_, getErr := d.sessions.GetSession(context.Background(), sessionA)
			if (getErr != nil) != tc.wantGone {
				t.Fatalf("session removed = %v, want %v", getErr != nil, tc.wantGone)
			}
			if tc.gate.recorded != tc.recorded {
				t.Fatalf("refusals audited = %d, want %d", tc.gate.recorded, tc.recorded)
			}
		})
	}
	// SCIM off: no gate, the session passes as before.
	d, ents := extprocDeps(t, true, true)
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	if tenant, err := d.extprocAuthenticator()(request()); err != nil || tenant != tenantA {
		t.Fatalf("SCIM off: %q, %v", tenant, err)
	}
}
