//go:build integration

package contextfw

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

// secretFixture is testdata/secret-public-model.json: recorded governance responses for
// POST /v1/context/retrievals and POST /v1/context/flow-decisions, the chunks, and the
// expected outcome per case (cases run in order and share AgentRuns).
type secretFixture struct {
	TenantID  string `json:"tenant_id"`
	Principal string `json:"principal"`
	SourceID  string `json:"source_id"`
	Chunks    map[string]struct {
		ID             string   `json:"id"`
		Content        string   `json:"content"`
		Classification string   `json:"classification"`
		Purpose        []string `json:"purpose"`
		Taint          []string `json:"taint"`
	} `json:"chunks"`
	Cases []secretCase `json:"cases"`
}

type recordedReply struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

type secretCase struct {
	Name        string          `json:"name"`
	Run         string          `json:"run"`
	Chunk       string          `json:"chunk"`
	Query       string          `json:"query"`
	Destination Destination     `json:"destination"`
	Authorize   recordedReply   `json:"authorize"`
	FlowRequest json.RawMessage `json:"flow_request"`
	Flow        *recordedReply  `json:"flow"`
	Expect      struct {
		Deliver   string `json:"deliver"`
		Reason    string `json:"reason"`
		Sent      int    `json:"sent"`
		FlowCalls int    `json:"flow_calls"`
	} `json:"expect"`
}

func loadSecretFixture(t *testing.T) secretFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "secret-public-model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx secretFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

// flowReplay serves the recorded governance responses. Retrievals are keyed by query_ref;
// flow decisions by the exact canonical request body, so a request the recording does
// not contain (e.g. a run taint that failed to propagate) gets a 500 and is denied.
type flowReplay struct {
	mu        sync.Mutex
	retrieval map[string]recordedReply
	flows     map[string]recordedReply
	flowCalls int
	flowKeys  []string
}

func canonicalJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func (p *flowReplay) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		var reply recordedReply
		var ok bool
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/context/retrievals":
			var req struct {
				QueryRef string `json:"query_ref"`
			}
			_ = json.Unmarshal(raw, &req)
			reply, ok = p.retrieval[req.QueryRef]
		case "POST /v1/context/flow-decisions":
			p.flowCalls++
			p.flowKeys = append(p.flowKeys, r.Header.Get("Idempotency-Key"))
			reply, ok = p.flows[canonicalJSON(t, raw)]
		}
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(reply.Status)
		_, _ = w.Write(reply.Body)
	})
}

// valkeyFixture is a real Valkey 9.1.2 container (testcontainers, random name, terminated
// by its own handle).
type valkeyFixture struct {
	addr, password string
}

func startValkey(t *testing.T) valkeyFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(buf)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: valkeyImage, ExposedPorts: []string{"6379/tcp"}, Cmd: []string{"valkey-server", "--requirepass", password, "--save", "", "--appendonly", "no"},
		WaitingFor: wait.ForAll(wait.ForLog("Ready to accept connections"), wait.ForListeningPort("6379/tcp")).WithDeadline(90 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	vk := valkeyFixture{addr: net.JoinHostPort(host, port.Port()), password: password}
	// The host port forward can lag the container's readiness log: wait for a PING.
	deadline := time.Now().Add(30 * time.Second)
	for !vk.ping() {
		if time.Now().After(deadline) {
			t.Fatal("valkey not reachable")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return vk
}

func (v valkeyFixture) ping() bool {
	conn, err := net.DialTimeout("tcp", v.addr, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	cmd := fmt.Sprintf("*2\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n*1\r\n$4\r\nPING\r\n", len(v.password), v.password)
	if _, err = io.WriteString(conn, cmd); err != nil {
		return false
	}
	r := bufio.NewReader(conn)
	auth, err1 := r.ReadString('\n')
	pong, err2 := r.ReadString('\n')
	return err1 == nil && err2 == nil && auth == "+OK\r\n" && pong == "+PONG\r\n"
}

// valkeyDo runs one command for assertions (integer, bulk and array-of-bulk replies).
func (v valkeyFixture) do(t *testing.T, args ...string) []string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", v.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var b strings.Builder
	for _, cmd := range [][]string{{"AUTH", v.password}, args} {
		fmt.Fprintf(&b, "*%d\r\n", len(cmd))
		for _, a := range cmd {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
		}
	}
	if _, err = io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	line := func() string {
		s, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(s, "\r\n")
	}
	if auth := line(); auth != "+OK" {
		t.Fatalf("valkey auth: %s", auth)
	}
	head := line()
	switch head[0] {
	case ':', '+':
		return []string{head[1:]}
	case '*':
		n, _ := strconv.Atoi(head[1:])
		out := make([]string, 0, n)
		for i := 0; i < n; i++ {
			_ = line()
			out = append(out, line())
		}
		return out
	}
	t.Fatalf("valkey reply %q", head)
	return nil
}

func fixtureEnvelope(fx secretFixture, actionID string) *platformv1.ActionEnvelopeV1 {
	env := testEnvelope(fx.TenantID)
	env.ActionId = actionID
	env.Classification = []string{"public"}
	env.Principal.Id = fx.Principal
	return env
}

// TestSecretLabelCannotGoToPublicModelProvider: with the installed hooks and the IFC guard
// registered through InstallDestinationGuard, a real Valkey run-taint store and the
// recorded governance responses, a SECRET chunk retrieved into an AgentRun is never sent
// to a public model provider (declared or registry-resolved), it can go to a private
// model, a later step of the same run that retrieves only public data is still denied
// (run taint propagated, never removed), and a clean run may use the public model.
func TestSecretLabelCannotGoToPublicModelProvider(t *testing.T) {
	fx := loadSecretFixture(t)
	vk := startValkey(t)
	replay := &flowReplay{retrieval: map[string]recordedReply{}, flows: map[string]recordedReply{}}
	for _, c := range fx.Cases {
		replay.retrieval["tenants/"+fx.TenantID+"/context/queries/"+c.Query] = c.Authorize
		if c.Flow != nil {
			replay.flows[canonicalJSON(t, c.FlowRequest)] = *c.Flow
		}
	}
	srv := httptest.NewServer(replay.handler(t))
	defer srv.Close()

	resetP5Hooks()
	t.Cleanup(resetP5Hooks)
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	runs, err := taint.NewValkeyRunStore(vk.addr, vk.password)
	if err != nil {
		t.Fatal(err)
	}
	decider, err := NewHTTPFlowDecider(srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = InstallDestinationGuard(runs, decider); err != nil {
		t.Fatal(err)
	}
	authz, err := NewHTTPAuthorizer(srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := time.Now().Add(10 * time.Minute)
	// The trusted runtime starts each run once (owner + started marker).
	startCtx, _ := tenancy.WithTenant(context.Background(), fx.TenantID)
	for _, c := range fx.Cases {
		if err = runs.Start(startCtx, fx.TenantID, taint.Run{ID: c.Run, LeaseUntil: lease}); err != nil {
			t.Fatalf("start %s: %v", c.Run, err)
		}
	}
	for i, c := range fx.Cases {
		chunk := fx.Chunks[c.Chunk]
		src := &fakeSource{chunks: []RawChunk{{ID: chunk.ID, Content: chunk.Content, Classification: chunk.Classification, Purpose: chunk.Purpose, Taint: chunk.Taint}}}
		m := newTestMediator(authz, src, true)
		base, err := tenancy.WithTenant(context.Background(), fx.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		ctx := taint.WithRun(base, taint.Run{ID: c.Run, LeaseUntil: lease})
		env := fixtureEnvelope(fx, fmt.Sprintf("01999999-0000-7000-8000-0000000003%02d", i))
		req := RetrievalRequest{TenantID: fx.TenantID, Principal: fx.Principal, Purpose: "support.answer", SourceID: fx.SourceID,
			QueryRef: "tenants/" + fx.TenantID + "/context/queries/" + c.Query, Classification: []string{chunk.Classification},
			Destination: c.Destination, IdempotencyKey: "retrieve-" + c.Name}
		got, err := m.Retrieve(ctx, req, env)
		if err != nil {
			t.Fatalf("%s: retrieve: %v", c.Name, err)
		}
		before := replay.flowCalls
		sink := &recordingSink{}
		err = m.Deliver(ctx, env, got, c.Destination, sink)
		switch c.Expect.Deliver {
		case "denied":
			if !errors.Is(err, ErrDestinationDenied) || !errors.Is(err, ErrFlowDenied) || reasonOf(err) != c.Expect.Reason {
				t.Fatalf("%s: deliver = %v (reason %q), want deny %q", c.Name, err, reasonOf(err), c.Expect.Reason)
			}
		case "delivered":
			if err != nil {
				t.Fatalf("%s: deliver: %v", c.Name, err)
			}
		}
		if sink.calls != c.Expect.Sent || replay.flowCalls-before != c.Expect.FlowCalls {
			t.Fatalf("%s: sent=%d flow calls=%d, want %d/%d", c.Name, sink.calls, replay.flowCalls-before, c.Expect.Sent, c.Expect.FlowCalls)
		}
		// The SECRET content never reaches a public destination.
		for _, dest := range sink.dests {
			if dest.ID == "public-llm/gpt-x" {
				for _, ch := range sink.chunks[0] {
					if strings.Contains(ch.Content, "FIXTURE-SECRET") {
						t.Fatalf("%s: secret content sent to the public model", c.Name)
					}
				}
			}
		}
		// Every envelope that left carries the joined run taint.
		for _, e := range sink.envelopes {
			assertEnvelopeValid(t, e)
		}
	}
	// Run taint in Valkey: owned by the tenant, joined, and expiring with the lease.
	members := strings.Join(vk.do(t, "SMEMBERS", taint.RunKey(fx.Cases[0].Run)), " ")
	for _, want := range []string{"o:" + fx.TenantID, "s:started", "c:secret", "c:public", "l:pii", "l:retrieved"} {
		if !strings.Contains(members, want) {
			t.Fatalf("run taint %q missing %s", members, want)
		}
	}
	clean := strings.Join(vk.do(t, "SMEMBERS", taint.RunKey(fx.Cases[len(fx.Cases)-1].Run)), " ")
	if strings.Contains(clean, "c:secret") || strings.Contains(clean, "l:pii") {
		t.Fatalf("clean run polluted: %s", clean)
	}
	ttl, _ := strconv.ParseInt(vk.do(t, "PTTL", taint.RunKey(fx.Cases[0].Run))[0], 10, 64)
	// TTL = remaining lease + grace, relative to Valkey's clock (absorbs clock skew).
	if want := (time.Until(lease) + taint.RunTaintGrace).Milliseconds(); ttl < want-10000 || ttl > want+1000 {
		t.Fatalf("run taint TTL %dms does not follow the lease plus grace (%dms)", ttl, want)
	}
	// A shorter lease never shortens the TTL (PEXPIREAT GT).
	env := fixtureEnvelope(fx, "01999999-0000-7000-8000-0000000003ff")
	base, _ := tenancy.WithTenant(context.Background(), fx.TenantID)
	if _, err = taint.Propagate(base, runs, fx.TenantID, taint.Run{ID: fx.Cases[0].Run, LeaseUntil: time.Now().Add(time.Minute)}, env); err != nil {
		t.Fatal(err)
	}
	after, _ := strconv.ParseInt(vk.do(t, "PTTL", taint.RunKey(fx.Cases[0].Run))[0], 10, 64)
	if after < 5*60*1000 {
		t.Fatalf("TTL shortened to %dms", after)
	}
	// Another tenant cannot join this run's taint: fail closed.
	other, _ := tenancy.WithTenant(context.Background(), tenantB)
	foreign := testEnvelope(tenantB)
	foreign.Classification = []string{"public"}
	before := strings.Join(vk.do(t, "SMEMBERS", taint.RunKey(fx.Cases[0].Run)), " ")
	foreign.Labels = map[string]string{taint.LabelKey: "tool-output"}
	if _, err = taint.Propagate(other, runs, tenantB, taint.Run{ID: fx.Cases[0].Run, LeaseUntil: lease}, foreign); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("cross-tenant run: %v", err)
	}
	if err = runs.Start(other, tenantB, taint.Run{ID: fx.Cases[0].Run, LeaseUntil: lease}); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("cross-tenant start: %v", err)
	}
	// The foreign merge wrote nothing (owner check before any write).
	if afterForeign := strings.Join(vk.do(t, "SMEMBERS", taint.RunKey(fx.Cases[0].Run)), " "); afterForeign != before || strings.Contains(afterForeign, tenantB) {
		t.Fatalf("foreign tenant polluted the run key: %s -> %s", before, afterForeign)
	}

	// Lost run taint on real Valkey: every case is denied through the registered guard and
	// nothing reaches the control plane or a sink. The positive control is a started run.
	pubDest := Destination{Kind: "model", ID: "public-llm/gpt-x", Region: "us-east-1"}
	guard := currentP5().guard
	lostCase := func(name, runID string, leaseFor time.Duration) {
		t.Helper()
		calls := replay.flowCalls
		env := fixtureEnvelope(fx, "01999999-0000-7000-8000-0000000004"+runID[len(runID)-2:])
		err := guard.Allow(taint.WithRun(base, taint.Run{ID: runID, LeaseUntil: time.Now().Add(leaseFor)}), env, pubDest)
		if reasonOf(err) != reasonRunTaintLost || replay.flowCalls != calls {
			t.Fatalf("%s: %v (reason %q), flow calls %d", name, err, reasonOf(err), replay.flowCalls-calls)
		}
		if vk.do(t, "EXISTS", taint.RunKey(runID))[0] != "0" {
			t.Fatalf("%s: a lost run key was recreated", name)
		}
	}
	secretRun := func(runID string) {
		t.Helper()
		if err := runs.Start(base, fx.TenantID, taint.Run{ID: runID, LeaseUntil: lease}); err != nil {
			t.Fatal(err)
		}
		env := fixtureEnvelope(fx, "01999999-0000-7000-8000-0000000005"+runID[len(runID)-2:])
		env.Classification, env.Labels = []string{"secret"}, map[string]string{taint.LabelKey: "pii"}
		if _, err := taint.Propagate(base, runs, fx.TenantID, taint.Run{ID: runID, LeaseUntil: lease}, env); err != nil {
			t.Fatal(err)
		}
	}
	// Key deleted mid-run (eviction, restart or failover).
	secretRun("01999999-0000-7000-8000-0000000000c1")
	vk.do(t, "DEL", taint.RunKey("01999999-0000-7000-8000-0000000000c1"))
	lostCase("key deleted mid-run", "01999999-0000-7000-8000-0000000000c1", 10*time.Minute)
	// Key expired, then the runtime renews the lease and continues.
	secretRun("01999999-0000-7000-8000-0000000000c2")
	vk.do(t, "PEXPIRE", taint.RunKey("01999999-0000-7000-8000-0000000000c2"), "1")
	time.Sleep(20 * time.Millisecond)
	lostCase("lease renewed after expiry", "01999999-0000-7000-8000-0000000000c2", time.Hour)
	// Skewed clock: Valkey expired the key while the app clock still sees a live lease.
	secretRun("01999999-0000-7000-8000-0000000000c3")
	vk.do(t, "PEXPIRE", taint.RunKey("01999999-0000-7000-8000-0000000000c3"), "1")
	time.Sleep(20 * time.Millisecond)
	lostCase("skewed clock", "01999999-0000-7000-8000-0000000000c3", 10*time.Minute)
	// Never started.
	lostCase("never started", "01999999-0000-7000-8000-0000000000c4", 10*time.Minute)
	// Positive control: a started run with secret taint reaches the policy and is denied
	// as secret_to_public, not as lost (the delivered private-model cases above are the
	// allow controls).
	secretRun("01999999-0000-7000-8000-0000000000c5")
	ctl := fixtureEnvelope(fx, "01999999-0000-7000-8000-0000000006c5")
	if err = guard.Allow(taint.WithRun(base, taint.Run{ID: "01999999-0000-7000-8000-0000000000c5", LeaseUntil: lease}), ctl,
		Destination{Kind: "model", ID: "public-llm/gpt-x", Region: "us-east-1", Visibility: "public"}); reasonOf(err) != taint.ReasonSecretToPublic {
		t.Fatalf("positive control (started run): %v", err)
	}
	// Valkey unreachable: the guard denies (fail closed) and nothing is sent.
	down, _ := taint.NewValkeyRunStore("127.0.0.1:1", "x")
	g, _ := NewIFCGuard(down, decider)
	if err = g.Allow(taint.WithRun(base, taint.Run{ID: fx.Cases[0].Run, LeaseUntil: lease}), fixtureEnvelope(fx, "01999999-0000-7000-8000-0000000003fe"),
		Destination{Kind: "model", ID: "tenant-llm/local", Region: "eu-west-1"}); reasonOf(err) != reasonRunTaintUnavailable {
		t.Fatalf("valkey down: %v", err)
	}
	for _, k := range replay.flowKeys {
		if !strings.HasPrefix(k, "ifc-") {
			t.Fatalf("flow idempotency key %q", k)
		}
	}
}
