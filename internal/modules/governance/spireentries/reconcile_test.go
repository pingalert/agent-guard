package spireentries

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

const collectionPath = "/apis/spire.spiffe.io/v1alpha1/clusterspiffeids"

// fakeAPI is an in-memory Kubernetes API server for cluster-scoped ClusterSPIFFEIDs. It records
// every request and honours labelSelector, resourceVersion preconditions and 409 conflicts.
type fakeAPI struct {
	mu       sync.Mutex
	objects  map[string]ClusterSPIFFEID
	rv       int
	requests []string
	// hook may answer a request itself (status != 0).
	hook func(r *http.Request) (status int, body string)
	srv  *httptest.Server
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{objects: map[string]ClusterSPIFFEID{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
}

// put stores an object as if created by someone else (bypassing the writer).
func (f *fakeAPI) put(obj ClusterSPIFFEID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rv++
	obj.Metadata.ResourceVersion = strconv.Itoa(f.rv)
	obj.Metadata.UID = "uid-" + obj.Metadata.Name
	obj.Metadata.CreationTimestamp = "2026-10-03T00:00:00Z"
	obj.Metadata.Generation = 1
	f.objects[obj.Metadata.Name] = obj
}

func (f *fakeAPI) get(name string) (ClusterSPIFFEID, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[name]
	return o, ok
}

func (f *fakeAPI) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.objects {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (f *fakeAPI) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	hook := f.hook
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, `{"kind":"Status","code":401}`, http.StatusUnauthorized)
		return
	}
	if hook != nil {
		if status, body := hook(r); status != 0 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	name := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, collectionPath), "/")
	if !strings.HasPrefix(r.URL.Path, collectionPath) {
		http.NotFound(w, r)
		return
	}
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == http.MethodGet && name == "":
		sel := r.URL.Query().Get("labelSelector")
		k, v, _ := strings.Cut(sel, "=")
		items := []ClusterSPIFFEID{}
		var keys []string
		for n := range f.objects {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			o := f.objects[n]
			if sel == "" || o.Metadata.Labels[k] == v {
				items = append(items, o)
			}
		}
		writeJSON(200, map[string]any{"apiVersion": APIVersion, "kind": "ClusterSPIFFEIDList", "metadata": map[string]any{"resourceVersion": strconv.Itoa(f.rv)}, "items": items})
	case r.Method == http.MethodGet:
		o, ok := f.objects[name]
		if !ok {
			writeJSON(404, map[string]any{"kind": "Status", "code": 404})
			return
		}
		writeJSON(200, o)
	case r.Method == http.MethodPost && name == "":
		var o ClusterSPIFFEID
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			writeJSON(400, map[string]any{"kind": "Status", "code": 400})
			return
		}
		if _, exists := f.objects[o.Metadata.Name]; exists {
			writeJSON(409, map[string]any{"kind": "Status", "code": 409, "reason": "AlreadyExists"})
			return
		}
		f.rv++
		o.Metadata.ResourceVersion = strconv.Itoa(f.rv)
		f.objects[o.Metadata.Name] = o
		writeJSON(201, o)
	case r.Method == http.MethodPut:
		var o ClusterSPIFFEID
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil || o.Metadata.Name != name {
			writeJSON(400, map[string]any{"kind": "Status", "code": 400})
			return
		}
		cur, ok := f.objects[name]
		if !ok {
			writeJSON(404, map[string]any{"kind": "Status", "code": 404})
			return
		}
		if o.Metadata.ResourceVersion == "" || o.Metadata.ResourceVersion != cur.Metadata.ResourceVersion {
			writeJSON(409, map[string]any{"kind": "Status", "code": 409, "reason": "Conflict"})
			return
		}
		f.rv++
		o.Metadata.ResourceVersion = strconv.Itoa(f.rv)
		f.objects[name] = o
		writeJSON(200, o)
	case r.Method == http.MethodDelete:
		cur, ok := f.objects[name]
		if !ok {
			writeJSON(404, map[string]any{"kind": "Status", "code": 404})
			return
		}
		var opts struct {
			Preconditions struct {
				ResourceVersion string `json:"resourceVersion"`
			} `json:"preconditions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&opts)
		if opts.Preconditions.ResourceVersion == "" || opts.Preconditions.ResourceVersion != cur.Metadata.ResourceVersion {
			writeJSON(409, map[string]any{"kind": "Status", "code": 409, "reason": "Conflict"})
			return
		}
		delete(f.objects, name)
		writeJSON(200, map[string]any{"kind": "Status", "status": "Success"})
	default:
		writeJSON(405, map[string]any{"kind": "Status", "code": 405})
	}
}

func tokenFile(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newTestClient(t *testing.T, f *fakeAPI) *KubeClient {
	t.Helper()
	c, err := NewKubeClient(f.srv.URL, f.caPEM(), tokenFile(t, "test-token"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fakeRegistry returns per-tenant active agents or an error.
type fakeRegistry struct {
	agents map[string][]string
	fail   map[string]bool
}

func (r *fakeRegistry) ActiveAgents(_ context.Context, tenant string) ([]AgentRef, error) {
	if r.fail[tenant] {
		return nil, errors.New("registry unavailable")
	}
	var out []AgentRef
	for _, a := range r.agents[tenant] {
		out = append(out, AgentRef{TenantID: tenant, AgentID: a})
	}
	return out, nil
}

func newReconciler(t *testing.T, f *fakeAPI, reg Registry) (*Reconciler, *prometheus.Registry) {
	t.Helper()
	pr := prometheus.NewRegistry()
	return &Reconciler{Registry: reg, Store: newTestClient(t, f), Namespaces: testMap(), Config: testCfg, Metrics: NewMetrics(pr)}, pr
}

// reconcileCount reads agent_spire_entries_reconcile_total{result} from the reconciler's registry.
func reconcileCount(t *testing.T, r *Reconciler, result string) float64 {
	t.Helper()
	families, err := r.Metrics.gatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range families {
		if mf.GetName() != "agent_spire_entries_reconcile_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// platformObject is tool-gw entry as the chart renders it.
func platformObject() ClusterSPIFFEID {
	return ClusterSPIFFEID{APIVersion: APIVersion, Kind: Kind,
		Metadata: ObjectMeta{Name: "agent-guard-platform-tool-gw", Labels: map[string]string{"app.kubernetes.io/name": "spire-entries"}},
		Spec: Spec{ClassName: ClassName, SPIFFEIDTemplate: "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}",
			WorkloadSelectorTemplates: []string{"k8s:sa:tool-gw"}, TTL: "600s", JWTTTL: "300s",
			NamespaceSelector: &LabelSelector{MatchLabels: map[string]string{NamespaceNameKey: release}},
			PodSelector:       &LabelSelector{MatchLabels: map[string]string{"app": "tool-gw"}}}}
}

func TestReconcileCreatesDesired(t *testing.T) {
	f := newFakeAPI(t)
	r, _ := newReconciler(t, f, &fakeRegistry{agents: map[string][]string{tenantA: {agentA1, agentA2}, tenantB: {agentB1}}})
	res, err := r.Tick(context.Background())
	if err != nil || res.Created != 3 {
		t.Fatalf("tick: %+v %v", res, err)
	}
	if got := f.names(); strings.Join(got, ",") != NamePrefix+agentA1+","+NamePrefix+agentA2+","+NamePrefix+agentB1 {
		t.Fatalf("objects: %v", got)
	}
	// Idempotent: a second tick writes nothing.
	before := len(f.writes())
	if res, err := r.Tick(context.Background()); err != nil || res.Created+res.Updated+res.Deleted != 0 || len(f.writes()) != before {
		t.Fatalf("second tick wrote: %+v %v %v", res, err, f.writes()[before:])
	}
	if reconcileCount(t, r, "ok") != 2 {
		t.Fatal("ok ticks not counted")
	}
}

func TestReconcileDeletesRetired(t *testing.T) {
	f := newFakeAPI(t)
	reg := &fakeRegistry{agents: map[string][]string{tenantA: {agentA1, agentA2}, tenantB: {agentB1}}}
	r, _ := newReconciler(t, f, reg)
	if _, err := r.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	reg.agents[tenantA] = []string{agentA1} // agentA2 retired (soft-deleted)
	res, err := r.Tick(context.Background())
	if err != nil || res.Deleted != 1 {
		t.Fatalf("retire tick: %+v %v", res, err)
	}
	if _, ok := f.get(NamePrefix + agentA2); ok {
		t.Fatal("retired agent's object still present")
	}
	// The delete carried the resourceVersion precondition (the fake refuses otherwise).
	var deletes []string
	for _, w := range f.writes() {
		if strings.HasPrefix(w, "DELETE ") {
			deletes = append(deletes, w)
		}
	}
	if len(deletes) != 1 || deletes[0] != "DELETE "+collectionPath+"/"+NamePrefix+agentA2 {
		t.Fatalf("deletes: %v", deletes)
	}
	// Removing a tenant from the namespace map deletes its objects (mapping changed).
	r.Namespaces = NamespaceMap{tenantA: nsA}
	res, err = r.Tick(context.Background())
	if err != nil || res.Deleted != 1 {
		t.Fatalf("unmapped tenant tick: %+v %v", res, err)
	}
	if _, ok := f.get(NamePrefix + agentB1); ok {
		t.Fatal("object of an unmapped tenant kept")
	}
	// A tenant remapped to another namespace has its objects updated to that namespace.
	r.Namespaces = NamespaceMap{tenantA: "tenant-a-moved"}
	if res, err := r.Tick(context.Background()); err != nil || res.Updated != 1 {
		t.Fatalf("remap tick: %+v %v", res, err)
	}
	o, _ := f.get(NamePrefix + agentA1)
	if o.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] != "tenant-a-moved" {
		t.Fatalf("remapped namespace not applied: %+v", o.Spec.NamespaceSelector)
	}
}

func TestReconcileSkipsOnReadError(t *testing.T) {
	f := newFakeAPI(t)
	reg := &fakeRegistry{agents: map[string][]string{tenantA: {agentA1}, tenantB: {agentB1}}}
	r, _ := newReconciler(t, f, reg)
	if _, err := r.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	// tenantB's read fails while its agent was retired and a new one added: nothing changes for
	// tenantB; tenantA still converges (agentA2 created).
	reg.agents[tenantB] = []string{"01999999-0000-7000-8000-00000000b102"}
	reg.agents[tenantA] = []string{agentA1, agentA2}
	reg.fail = map[string]bool{tenantB: true}
	before := len(f.writes())
	res, err := r.Tick(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.FailedTenants) != 1 || res.FailedTenants[0] != tenantB || res.Created != 1 || res.Deleted != 0 {
		t.Fatalf("result: %+v", res)
	}
	for _, w := range f.writes()[before:] {
		if strings.Contains(w, agentB1) || strings.Contains(w, "b102") {
			t.Fatalf("write for the unreadable tenant: %s", w)
		}
	}
	if _, ok := f.get(NamePrefix + agentB1); !ok {
		t.Fatal("object deleted without a successful registry read")
	}
	if reconcileCount(t, r, "partial") != 1 {
		t.Fatal("partial tick not counted")
	}
	// A registry row of another tenant (RLS breach) or a malformed row fails the tenant closed.
	reg.fail = nil
	r.Registry = registryFunc(func(_ context.Context, tenant string) ([]AgentRef, error) {
		if tenant == tenantB {
			return []AgentRef{{TenantID: tenantA, AgentID: "01999999-0000-7000-8000-00000000b103"}}, nil
		}
		return []AgentRef{{TenantID: tenant, AgentID: "not-a-uuid"}}, nil
	})
	before = len(f.writes())
	res, err = r.Tick(context.Background())
	if err != nil || len(res.FailedTenants) != 2 || len(f.writes()) != before {
		t.Fatalf("malformed registry rows changed state: %+v %v %v", res, err, f.writes()[before:])
	}
}

type registryFunc func(context.Context, string) ([]AgentRef, error)

func (f registryFunc) ActiveAgents(ctx context.Context, tenant string) ([]AgentRef, error) {
	return f(ctx, tenant)
}

func TestReconcileRepairsDrift(t *testing.T) {
	f := newFakeAPI(t)
	r, _ := newReconciler(t, f, &fakeRegistry{agents: map[string][]string{tenantA: {agentA1}}})
	drift := map[string]func(*ClusterSPIFFEID){
		"namespace":    func(o *ClusterSPIFFEID) { o.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] = nsB },
		"service acct": func(o *ClusterSPIFFEID) { o.Spec.WorkloadSelectorTemplates = []string{"k8s:sa:default"} },
		"spiffe id": func(o *ClusterSPIFFEID) {
			o.Spec.SPIFFEIDTemplate = "spiffe://{{ .TrustDomain }}/tenant/" + tenantB + "/agent/" + agentA1
		},
		"ttl":          func(o *ClusterSPIFFEID) { o.Spec.TTL = "3600s" },
		"admin":        func(o *ClusterSPIFFEID) { o.Spec.Admin = true },
		"tenant label": func(o *ClusterSPIFFEID) { o.Metadata.Labels[TenantLabel] = tenantB },
	}
	for name, mutate := range drift {
		t.Run(name, func(t *testing.T) {
			obj := build(tenantA, agentA1, nsA)
			mutate(&obj)
			f.put(obj)
			res, err := r.Tick(context.Background())
			if err != nil || res.Updated != 1 {
				t.Fatalf("tick: %+v %v", res, err)
			}
			got, _ := f.get(NamePrefix + agentA1)
			if err := Validate(got, testMap(), testCfg); err != nil {
				t.Fatalf("drift not repaired: %v", err)
			}
		})
	}
	// An equivalent TTL spelling is not drift.
	obj := build(tenantA, agentA1, nsA)
	obj.Spec.TTL, obj.Spec.JWTTTL = "10m0s", "5m0s"
	f.put(obj)
	if res, err := r.Tick(context.Background()); err != nil || res.Updated != 0 {
		t.Fatalf("equivalent TTL treated as drift: %+v %v", res, err)
	}
}

func TestWriterNeverTouchesUnmanaged(t *testing.T) {
	f := newFakeAPI(t)
	platform := platformObject()
	f.put(platform)
	// A hand-made object that carries the managed-by label but not the name prefix, and one
	// with the prefix but no label: neither is ever written.
	labelled := platformObject()
	labelled.Metadata.Name = "agent-guard-platform-worker-temporal"
	labelled.Metadata.Labels = map[string]string{ManagedByLabel: ManagedByValue, TenantLabel: tenantA}
	f.put(labelled)
	prefixed := build(tenantA, "01999999-0000-7000-8000-00000000a1ff", nsA)
	delete(prefixed.Metadata.Labels, ManagedByLabel)
	f.put(prefixed)
	r, _ := newReconciler(t, f, &fakeRegistry{agents: map[string][]string{tenantA: {agentA1}}})
	before := len(f.writes())
	if _, err := r.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, w := range f.writes()[before:] {
		if strings.Contains(w, "agent-guard-platform-") || strings.Contains(w, "a1ff") {
			t.Fatalf("writer touched an unmanaged object: %s", w)
		}
	}
	for _, name := range []string{platform.Metadata.Name, labelled.Metadata.Name, prefixed.Metadata.Name} {
		if _, ok := f.get(name); !ok {
			t.Fatalf("%s removed", name)
		}
	}
	// The client itself refuses: create, update and delete of unmanaged names or labels never
	// reach the API server, nor does a name that could escape the collection path.
	c := newTestClient(t, f)
	before = len(f.requests)
	ctx := context.Background()
	for name, err := range map[string]error{
		"update platform": c.Update(ctx, platform),
		"delete platform": c.Delete(ctx, platform),
		"create platform": c.Create(ctx, platform),
		"update labelled": c.Update(ctx, labelled),
		"delete labelled": c.Delete(ctx, labelled),
		"delete prefixed": c.Delete(ctx, prefixed),
		"path escape": c.Create(ctx, func() ClusterSPIFFEID {
			o := build(tenantA, agentA1, nsA)
			o.Metadata.Name = NamePrefix + "../../../api/v1/secrets"
			return o
		}()),
	} {
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: want ErrRefused, got %v", name, err)
		}
	}
	if len(f.requests) != before {
		t.Fatalf("refused writes reached the API server: %v", f.requests[before:])
	}
	// The reconciler never sends an object that fails Validate.
	bad := build(tenantA, agentA2, nsB)
	if err := r.write(ctx, "create", bad); !errors.Is(err, ErrRefused) {
		t.Fatalf("refused object written: %v", err)
	}
	if len(f.requests) != before {
		t.Fatal("refused object reached the API server")
	}
}

func TestReconcileConflictConverges(t *testing.T) {
	f := newFakeAPI(t)
	reg := &fakeRegistry{agents: map[string][]string{tenantA: {agentA1}}}
	r, _ := newReconciler(t, f, reg)
	drifted := build(tenantA, agentA1, nsA)
	drifted.Spec.TTL = "3600s"
	f.put(drifted)
	// Another replica updates the object between our list and our write: 409, skipped.
	var once sync.Once
	f.hook = func(req *http.Request) (int, string) {
		if req.Method == http.MethodPut {
			conflict := false
			once.Do(func() { conflict = true })
			if conflict {
				return 409, `{"kind":"Status","code":409,"reason":"Conflict"}`
			}
		}
		return 0, ""
	}
	res, err := r.Tick(context.Background())
	if err != nil || res.Conflicts != 1 || res.Updated != 0 {
		t.Fatalf("conflict tick: %+v %v", res, err)
	}
	if reconcileCount(t, r, "conflict") != 1 {
		t.Fatal("conflict not counted")
	}
	res, err = r.Tick(context.Background())
	if err != nil || res.Updated != 1 || res.Conflicts != 0 {
		t.Fatalf("converge tick: %+v %v", res, err)
	}
	// A create racing another replica's create (409 AlreadyExists) is skipped and converges.
	reg.agents[tenantA] = []string{agentA1, agentA2}
	var createOnce sync.Once
	f.hook = func(req *http.Request) (int, string) {
		if req.Method == http.MethodPost {
			conflict := false
			createOnce.Do(func() { conflict = true })
			if conflict {
				return 409, `{"kind":"Status","code":409,"reason":"AlreadyExists"}`
			}
		}
		return 0, ""
	}
	if res, err := r.Tick(context.Background()); err != nil || res.Conflicts != 1 {
		t.Fatalf("create conflict: %+v %v", res, err)
	}
	if res, err := r.Tick(context.Background()); err != nil || res.Created != 1 {
		t.Fatalf("create converge: %+v %v", res, err)
	}
	// Two writers with the same registry converge to the same state.
	r2, _ := newReconciler(t, f, reg)
	if res, err := r2.Tick(context.Background()); err != nil || res.Created+res.Updated+res.Deleted != 0 {
		t.Fatalf("second replica disagrees: %+v %v", res, err)
	}
}
