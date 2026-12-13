//go:build integration

// Run taint composed in the control API (CONTROL_API_RUN_TAINT), against
// PostgreSQL 18.6 and Valkey 9.1.2. Agent versions are registered through the mounted API; the
// run-start attestation gate is not composed in this build (it left with the data plane).

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

const (
	aePurpose = "evaluate"
	aeEnv     = "ci"
)

func aeDigest(label string) string {
	sum := sha256.Sum256([]byte("p3-m06-s03-t02/" + label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// aeFx is a composition with run taint on or off and its own Valkey for the run taint (the
// session Valkey of newCompFx is separate).
type aeFx struct {
	*compFx
	valkeyAddr, valkeyPassword string
	agentID                    string
}

type aeVersion struct {
	id string
}

func newRunTaintFx(t *testing.T, runTaint bool, configure ...func(*deps)) *aeFx {
	t.Helper()
	addr, password := startValkey(t)
	setup := func(d *deps) {
		d.cfg.valkeyAddr, d.cfg.valkeyPassword = addr, password
		d.cfg.runLease, d.cfg.runTaint = time.Hour, runTaint
	}
	fx := &aeFx{compFx: newCompFx(t, false, append([]func(*deps){setup}, configure...)...), valkeyAddr: addr, valkeyPassword: password}
	created := fx.call(t, http.MethodPost, "/v1/agents", `{"name":"run-taint-agent","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"`+principalA+`"}`,
		sessionA, csrfA, "ae-agent")
	var a struct {
		ID string `json:"id"`
	}
	if created.code != http.StatusCreated || json.Unmarshal([]byte(created.body), &a) != nil {
		t.Fatalf("agent = %d %s", created.code, created.body)
	}
	fx.agentID = a.ID
	return fx
}

// allDigests registers model, prompt, tool and policy; drop removes some.
func allDigests(label string, drop ...string) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"model", "prompt", "tool", "policy"} {
		out[k+"_digest"] = aeDigest(label + "/" + k)
	}
	for _, k := range drop {
		delete(out, k+"_digest")
	}
	return out
}

func (fx *aeFx) version(t *testing.T, label string, digests map[string]string) aeVersion {
	t.Helper()
	body := map[string]string{"artifact_digest": aeDigest(label + "/artifact"), "config_digest": aeDigest(label + "/config")}
	for k, v := range digests {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	got := fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/versions", string(raw), sessionA, csrfA, "ae-version-"+label)
	var v struct {
		ID string `json:"id"`
	}
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &v) != nil {
		t.Fatalf("version %s = %d %s", label, got.code, got.body)
	}
	return aeVersion{id: v.ID}
}

func (fx *aeFx) start(t *testing.T, versionID, key string) itResp {
	t.Helper()
	return fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/runs", `{"agent_version_id":"`+versionID+`","purpose":"`+aePurpose+`","environment":"`+aeEnv+`"}`,
		sessionA, csrfA, key)
}

func (fx *aeFx) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (fx *aeFx) runs(t *testing.T, versionID string) int {
	return fx.count(t, `SELECT count(*) FROM agent_runs WHERE agent_version_id = $1`, versionID)
}

func (fx *aeFx) audits(t *testing.T, action string) int {
	return fx.count(t, `SELECT count(*) FROM audit_events WHERE action = $1`, action)
}

func runID(t *testing.T, r itResp) string {
	t.Helper()
	var run struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(r.body), &run); err != nil || run.ID == "" {
		t.Fatalf("run body %s: %v", r.body, err)
	}
	return run.ID
}

// TestRunTaintIntegration (F21-F23, F31): with CONTROL_API_RUN_TAINT=enabled every created
// run's taint is started once in Valkey, owned by the tenant with the lease; a replay starts
// nothing; Valkey down refuses the start. Off, a run starts without any taint.
func TestRunTaintIntegration(t *testing.T) {
	fx := newRunTaintFx(t, true)
	v := fx.version(t, "taint", allDigests("taint"))
	var first itResp
	t.Run("started_with_lease", func(t *testing.T) {
		first = fx.start(t, v.id, "ae-taint-run")
		if first.code != http.StatusCreated {
			t.Fatalf("run start = %d %s", first.code, first.body)
		}
		key := taint.RunKey(runID(t, first))
		members, _ := valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "SMEMBERS", key).([]any)
		owned := map[string]bool{}
		for _, m := range members {
			s, _ := m.(string)
			owned[s] = true
		}
		if !owned["o:"+tenantA] || !owned["s:started"] {
			t.Fatalf("run taint %s members %v", key, members)
		}
		pttl, _ := valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "PTTL", key).(int64)
		lease := time.Hour.Milliseconds()
		if pttl <= lease || pttl > lease+taint.RunTaintGrace.Milliseconds() {
			t.Fatalf("PTTL %dms not in (%d, %d]", pttl, lease, lease+taint.RunTaintGrace.Milliseconds())
		}
		if metricValue(t, fx.d.metrics, "control_api_run_taint_starts_total", "result", "ok") != 1 {
			t.Fatal("run-taint start not counted")
		}
	})
	t.Run("replay_starts_once", func(t *testing.T) {
		replay := fx.start(t, v.id, "ae-taint-run")
		if replay.code != http.StatusCreated || runID(t, replay) != runID(t, first) || fx.runs(t, v.id) != 1 {
			t.Fatalf("replay = %d %s", replay.code, replay.body)
		}
		if metricValue(t, fx.d.metrics, "control_api_run_taint_starts_total", "result", "ok") != 1 {
			t.Fatal("replay started the run taint again")
		}
		keys, _ := valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "KEYS", "taint:run:*").([]any)
		if len(keys) != 1 {
			t.Fatalf("taint keys %v", keys)
		}
	})

	down := newRunTaintFx(t, true, func(d *deps) {
		store, err := taint.NewValkeyRunStore("127.0.0.1:1", "x")
		if err != nil {
			t.Fatal(err)
		}
		d.runStore = store
	})
	t.Run("valkey_down_503", func(t *testing.T) {
		v := down.version(t, "down", allDigests("down"))
		if got := down.start(t, v.id, "ae-down-run"); got.code != http.StatusServiceUnavailable || down.runs(t, v.id) != 0 {
			t.Fatalf("Valkey down: run start = %d %s", got.code, got.body)
		}
		if metricValue(t, down.d.metrics, "control_api_run_taint_starts_total", "result", "error") != 1 {
			t.Fatal("run-taint start error not counted")
		}
	})

	off := newRunTaintFx(t, false)
	t.Run("off_no_taint", func(t *testing.T) {
		if off.d.runTaint != nil {
			t.Fatal("run taint composed with CONTROL_API_RUN_TAINT unset")
		}
		v := off.version(t, "plain", nil)
		if got := off.start(t, v.id, "ae-off-run"); got.code != http.StatusCreated || off.runs(t, v.id) != 1 {
			t.Fatalf("run taint off: run start = %d %s", got.code, got.body)
		}
		if keys, _ := valkeyCmd(t, off.valkeyAddr, off.valkeyPassword, "KEYS", "taint:run:*").([]any); len(keys) != 0 {
			t.Fatalf("run taint started with it off: %v", keys)
		}
		if metricPresent(t, off.d.metrics, "control_api_run_taint_starts_total") {
			t.Fatal("control_api_run_taint_starts_total registered with run taint off")
		}
	})
}

// valkeyCmd runs one command (after AUTH) and returns the RESP2 reply: string, int64, nil or
// []any. A server error fails the test.
func valkeyCmd(t *testing.T, addr, password string, args ...string) any {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	send := func(a ...string) any {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(a))
		for _, s := range a {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(s), s)
		}
		if _, err := io.WriteString(conn, b.String()); err != nil {
			t.Fatal(err)
		}
		v, err := readRESP(r)
		if err != nil {
			t.Fatalf("valkey %s: %v", a[0], err)
		}
		return v
	}
	send("AUTH", password)
	return send(args...)
}

func readRESP(r *bufio.Reader) (any, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		buf := make([]byte, n+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		out := make([]any, n)
		for i := range out {
			if out[i], err = readRESP(r); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unexpected reply %q", line)
}
