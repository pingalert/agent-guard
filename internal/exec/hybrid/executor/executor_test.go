package executor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
)

const tenant = "01910000-0000-7000-8000-000000000001"
const dataplane = "dp-eu-1"
const itemID = "01910000-0000-8000-8000-000000000004"

var testNow = time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)

type reporterStub struct {
	mu     sync.Mutex
	bodies [][]byte
	err    error
}

func (r *reporterStub) Report(_ context.Context, id string, b []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id != itemID {
		return errors.New("wrong item")
	}
	r.bodies = append(r.bodies, append([]byte(nil), b...))
	return r.err
}

// sampleDescriptor is a payload-free descriptor with tenant-prefixed keys, as a stored item may
// carry one.
var sampleDescriptor = []byte(`{"kind":"sample","cases":[{"payload_ref":"tenants/` + tenant + `/datasets/case.json"}]}`)

// work is a delivered item of capability c; *.described capabilities carry a descriptor.
func work(c string) hybrid.WorkItem {
	exp := testNow.Add(time.Hour)
	w := hybrid.WorkItem{ID: itemID, Capability: c, Environment: "hybrid-dp", ExpiresAt: &exp}
	if strings.HasSuffix(c, ".described") {
		w.Descriptor = sampleDescriptor
	}
	return w
}

func fixture(t *testing.T) (*Executor, *reporterStub, *Journal) {
	t.Helper()
	j, e := OpenJournal(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = j.Close() })
	r := &reporterStub{}
	x, e := New(Config{TenantID: tenant, DataplaneID: dataplane, Reporter: r, Journal: j, Now: func() time.Time { return testNow }})
	if e != nil {
		t.Fatal(e)
	}
	return x, r, j
}

func result(t *testing.T, r *reporterStub) Result {
	t.Helper()
	if len(r.bodies) == 0 {
		t.Fatal("no result")
	}
	var out Result
	if e := json.Unmarshal(r.bodies[len(r.bodies)-1], &out); e != nil {
		t.Fatal(e)
	}
	return out
}

// TestExecutorRefusesEveryItem: every item with a valid id, whatever its
// capability, with or without a descriptor,
// is journaled executing and answered with the persisted failed invalid_item result; control's
// 404 (ErrTerminal) makes the journal rejected and Handle "rejected"; a 5xx or network error
// leaves it ready ("pending", resent on redelivery); a redelivery of a settled item is
// "duplicate"; an invalid id is "error". The executor has no store or sandbox to call.
func TestExecutorRefusesEveryItem(t *testing.T) {
	want := `{"dataplane_id":"` + dataplane + `","item_id":"` + itemID + `","outcome":"failed","failure_reason":"invalid_item","scores":[]}`
	for _, c := range []string{"agp.sample.described", "agp.sre.probe", "crm.contacts.lookup", "unexpected"} {
		t.Run(c, func(t *testing.T) {
			x, r, j := fixture(t)
			r.err = fmt.Errorf("%w: status 404", ErrTerminal)
			if got := x.Handle(context.Background(), work(c)); got != "rejected" {
				t.Fatalf("Handle = %q, want rejected", got)
			}
			en, _ := j.Get(itemID)
			if en.State != "rejected" || len(r.bodies) != 1 || string(r.bodies[0]) != want {
				t.Fatalf("state %q bodies %q", en.State, r.bodies)
			}
			if got := x.Handle(context.Background(), work(c)); got != "duplicate" || len(r.bodies) != 1 {
				t.Fatalf("redelivery = %q (reports %d)", got, len(r.bodies))
			}
		})
	}
	t.Run("control 5xx", func(t *testing.T) {
		x, r, j := fixture(t)
		r.err = errors.New("executor: control answered 503")
		if got := x.Handle(context.Background(), work("agp.sample.described")); got != "pending" {
			t.Fatalf("Handle = %q, want pending", got)
		}
		if en, _ := j.Get(itemID); en.State != "ready" || string(en.Body) != want {
			t.Fatalf("journal %q %s", en.State, en.Body)
		}
		r.err = fmt.Errorf("%w: status 404", ErrTerminal)
		if got := x.Handle(context.Background(), work("agp.sample.described")); got != "rejected" || len(r.bodies) != 2 || string(r.bodies[1]) != want {
			t.Fatalf("resend = %q bodies %q", got, r.bodies)
		}
	})
	t.Run("invalid id", func(t *testing.T) {
		x, r, _ := fixture(t)
		w := work("crm.contacts.lookup")
		w.ID = "01910000-0000-7000-8000-000000000004" // a UUIDv7, not an item id
		if got := x.Handle(context.Background(), w); got != "error" || len(r.bodies) != 0 {
			t.Fatalf("Handle = %q (reports %d)", got, len(r.bodies))
		}
	})
	if got := capabilityLabel("agp.sample.described"); got != "other" {
		t.Fatalf("capability label %q", got)
	}
}

// TestExecutorNewRequiresParts: tenant, data plane, reporter and journal are required.
func TestExecutorNewRequiresParts(t *testing.T) {
	j, e := OpenJournal(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	good := Config{TenantID: tenant, DataplaneID: dataplane, Reporter: &reporterStub{}, Journal: j}
	if _, e := New(good); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*Config){
		"tenant":    func(c *Config) { c.TenantID = "" },
		"dataplane": func(c *Config) { c.DataplaneID = "../dp" },
		"reporter":  func(c *Config) { c.Reporter = nil },
		"journal":   func(c *Config) { c.Journal = nil },
	} {
		c := good
		mutate(&c)
		if _, e := New(c); !errors.Is(e, ErrInvalid) {
			t.Fatalf("missing %s: %v", name, e)
		}
	}
}

func TestExecutorDeduplicates(t *testing.T) {
	x, r, _ := fixture(t)
	w := work("crm.contacts.lookup")
	for i := 0; i < 2; i++ {
		if e := x.Execute(context.Background(), w); e != nil {
			t.Fatal(e)
		}
	}
	if len(r.bodies) != 1 {
		t.Fatal("acknowledged item was resent")
	}
}

func TestExecutorResumesAfterCrash(t *testing.T) {
	x, r, j := fixture(t)
	w := work("crm.contacts.lookup")
	if e := j.Start(w.ID); e != nil {
		t.Fatal(e)
	}
	if e := x.Execute(context.Background(), w); e != nil {
		t.Fatal(e)
	}
	if len(r.bodies) != 1 {
		t.Fatal("interrupted item was not answered")
	}
}

func TestExecutorReplaysExactUnacknowledgedResult(t *testing.T) {
	x, r, j := fixture(t)
	w := work("crm.contacts.lookup")
	r.err = errors.New("disconnect")
	if e := x.Execute(context.Background(), w); e == nil {
		t.Fatal("missing report error")
	}
	r.err = nil
	if e := x.Execute(context.Background(), w); e != nil {
		t.Fatal(e)
	}
	if len(r.bodies) != 2 || string(r.bodies[0]) != string(r.bodies[1]) {
		t.Fatal("replay changed body")
	}
	entry, e := j.Get(w.ID)
	if e != nil || entry.State != "acknowledged" {
		t.Fatal("journal not acknowledged")
	}
}

// TestExecutorPreSplitUnreportable: an item a pre-split executor journaled unreportable stays
// local (never reported) and is labelled unreportable.
func TestExecutorPreSplitUnreportable(t *testing.T) {
	x, r, j := fixture(t)
	if e := j.unreportable(itemID); e != nil {
		t.Fatal(e)
	}
	if got := x.Handle(context.Background(), work("agp.sample.described")); got != "unreportable" || len(r.bodies) != 0 {
		t.Fatalf("Handle = %q (reports %d)", got, len(r.bodies))
	}
}

func TestJournalReopensExactResult(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	j, e := OpenJournal(dir)
	if e != nil {
		t.Fatal(e)
	}
	body := []byte(`{"dataplane_id":"` + dataplane + `","item_id":"` + itemID + `","outcome":"completed","scores":[]}`)
	if e = j.ready(itemID, body); e != nil {
		t.Fatal(e)
	}
	if e = j.Close(); e != nil {
		t.Fatal(e)
	}
	j, e = OpenJournal(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	got, e := j.Get(itemID)
	if e != nil || string(got.Body) != string(body) || got.State != "ready" || got.ResultHash != bodyHash(body) {
		t.Fatal("lost exact crash-replay body")
	}
}
func TestJournalRejectsUnsafeFiles(t *testing.T) {
	for _, name := range []string{".lock", "journal.json", "journal.next"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			target := filepath.Join(dir, "target")
			if e := os.WriteFile(target, []byte(`{}`), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink("target", filepath.Join(dir, name)); e != nil {
				t.Fatal(e)
			}
			j, e := OpenJournal(dir)
			if name == "journal.next" && e == nil {
				e = j.Start(itemID)
			}
			if j != nil {
				_ = j.Close()
			}
			if e == nil {
				t.Fatal("journal followed an unsafe file")
			}
			b, e := os.ReadFile(target)
			if e != nil || string(b) != `{}` {
				t.Fatal("unsafe target was changed")
			}
		})
	}
}
func TestJournalRejectsUnknownStateFields(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	b := []byte(`{"` + itemID + `":{"state":"executing","result_hash":"","body":null,"payload":"secret"}}`)
	if e := os.WriteFile(filepath.Join(dir, "journal.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	j, e := OpenJournal(dir)
	if j != nil {
		_ = j.Close()
	}
	if e == nil {
		t.Fatal("journal accepted an unknown field")
	}
}

// ---- reporter over the real hybrid mTLS client ----

type pkiCA struct {
	cert *x509.Certificate
	pem  []byte
	key  *ecdsa.PrivateKey
}

func newPKICA(t *testing.T) *pkiCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &pkiCA{cert: cert, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: key}
}

func (ca *pkiCA) leaf(t *testing.T, server bool) ([]byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	eku := x509.ExtKeyUsageClientAuth
	if server {
		eku = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC " + "PRIVATE KEY", Bytes: kder})
}

type controlStub struct {
	mu       sync.Mutex
	statuses []int
	bodies   [][]byte
	keys     []string
	paths    []string
}

func (c *controlStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bodies = append(c.bodies, b)
	c.keys = append(c.keys, r.Header.Get("Idempotency-Key"))
	c.paths = append(c.paths, r.URL.Path)
	status := http.StatusOK
	if len(c.statuses) > 0 {
		status, c.statuses = c.statuses[0], c.statuses[1:]
	}
	w.WriteHeader(status)
}

func reporterFixture(t *testing.T, statuses ...int) (*HTTPReporter, *controlStub, *int) {
	t.Helper()
	ca := newPKICA(t)
	sc, sk := ca.leaf(t, true)
	cc, ck := ca.leaf(t, false)
	stub := &controlStub{statuses: statuses}
	srv := httptest.NewUnstartedServer(stub)
	pair, _ := tls.X509KeyPair(sc, sk)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client, err := hybrid.NewMTLSClient(hybrid.ClientCertificate{Cert: cc, Key: ck, CACert: ca.pem}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	retries := 0
	r := &HTTPReporter{Client: client, Endpoint: srv.URL, Backoff: time.Millisecond, Retried: func() { retries++ },
		sleep: func(context.Context, time.Duration) error { return nil }}
	return r, stub, &retries
}

func TestReporterRetries(t *testing.T) {
	body := []byte(`{"item_id":"x"}`)
	t.Run("recovers", func(t *testing.T) {
		r, stub, retries := reporterFixture(t, 503, 500, 200)
		if e := r.Report(context.Background(), itemID, body); e != nil {
			t.Fatal(e)
		}
		if len(stub.bodies) != 3 || *retries != 2 {
			t.Fatalf("attempts %d retries %d", len(stub.bodies), *retries)
		}
		for i := range stub.bodies {
			if stub.keys[i] != itemID || stub.paths[i] != ResultPath || string(stub.bodies[i]) != string(body) {
				t.Fatal("retry changed key, path or body")
			}
		}
	})
	t.Run("bounded", func(t *testing.T) {
		r, stub, retries := reporterFixture(t, 503, 503, 503, 503, 503, 503, 503, 503)
		if e := r.Report(context.Background(), itemID, body); !errors.Is(e, ErrReportFailed) {
			t.Fatal(e)
		}
		if len(stub.bodies) != MaxReportAttempts || *retries != 5 {
			t.Fatalf("unbounded: %d attempts", len(stub.bodies))
		}
	})
	t.Run("backoff_grows", func(t *testing.T) {
		r, _, _ := reporterFixture(t, 503, 503, 503, 200)
		var waits []time.Duration
		r.Backoff = 100 * time.Millisecond
		r.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
		if e := r.Report(context.Background(), itemID, body); e != nil {
			t.Fatal(e)
		}
		for i, d := range waits {
			base := r.Backoff << i
			if d < base/2 || d > base {
				t.Fatalf("wait %d = %v outside [%v, %v]", i, d, base/2, base)
			}
		}
	})
}

func TestReporterTerminalStatuses(t *testing.T) {
	for _, status := range []int{404, 409, 412, 400} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			r, stub, _ := reporterFixture(t, status)
			if e := r.Report(context.Background(), itemID, []byte(`{}`)); !errors.Is(e, ErrTerminal) {
				t.Fatal(e)
			}
			if len(stub.bodies) != 1 {
				t.Fatal("terminal status retried")
			}
		})
	}
	t.Run("journal_rejected", func(t *testing.T) {
		x, rep, j := fixture(t)
		rep.err = fmt.Errorf("%w: status 409", ErrTerminal)
		if e := x.Execute(context.Background(), work("crm.contacts.lookup")); e != nil {
			t.Fatal(e)
		}
		if en, _ := j.Get(itemID); en.State != "rejected" {
			t.Fatal("terminal answer not journaled rejected")
		}
		if e := x.Execute(context.Background(), work("crm.contacts.lookup")); e != nil || len(rep.bodies) != 1 {
			t.Fatal("rejected item re-sent")
		}
	})
}

func TestReporterRefusesWithoutMTLS(t *testing.T) {
	r, stub, _ := reporterFixture(t)
	for name, mutate := range map[string]func(*HTTPReporter){
		"plain_client":  func(r *HTTPReporter) { r.Client = &http.Client{} },
		"http_endpoint": func(r *HTTPReporter) { r.Endpoint = strings.Replace(r.Endpoint, "https://", "http://", 1) },
		"nil_client":    func(r *HTTPReporter) { r.Client = nil },
	} {
		c := *r
		mutate(&c)
		if e := c.Report(context.Background(), itemID, []byte(`{}`)); !errors.Is(e, hybrid.ErrMTLSRequired) {
			t.Fatalf("%s: %v", name, e)
		}
	}
	if len(stub.bodies) != 0 {
		t.Fatal("request sent without mTLS")
	}
}

// ---- worker ----

type pullStub struct {
	mu      sync.Mutex
	batches [][]hybrid.WorkItem
	pulls   int
	done    chan struct{}
}

func (p *pullStub) Pull(context.Context) ([]hybrid.WorkItem, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pulls++
	if len(p.batches) == 0 {
		select {
		case <-p.done:
		default:
			close(p.done)
		}
		return nil, nil
	}
	b := p.batches[0]
	p.batches = p.batches[1:]
	return b, nil
}

// blockingReporter holds its first report until released, so one execution slot stays busy.
type blockingReporter struct {
	reporterStub
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingReporter) Report(ctx context.Context, id string, body []byte) error {
	b.once.Do(func() { close(b.started) })
	select {
	case <-b.release:
		return b.reporterStub.Report(ctx, id, body)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// capacityPuller yields one item, then waits for cancellation on the next pull. Its channels
// expose the actual Worker-to-WorkPuller calls, not a timer estimate.
type capacityPuller struct {
	item    hybrid.WorkItem
	calls   int
	resumed chan struct{}
}

func (p *capacityPuller) Pull(ctx context.Context) ([]hybrid.WorkItem, error) {
	p.calls++
	if p.calls == 1 {
		return []hybrid.WorkItem{p.item}, nil
	}
	close(p.resumed)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestWorkerPullBackpressure(t *testing.T) {
	for _, mode := range []string{"release_resumes_pull", "cancel_while_full"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				x, _, _ := fixture(t)
				rep := &blockingReporter{started: make(chan struct{}), release: make(chan struct{})}
				x.cfg.Reporter = rep
				pull := &capacityPuller{item: work("crm.contacts.lookup"), resumed: make(chan struct{})}
				worker := &Worker{Puller: pull, Executor: x, Concurrency: 1, PollInterval: time.Millisecond}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- worker.Run(ctx) }()
				defer func() {
					cancel()
					if err := <-done; !errors.Is(err, context.Canceled) {
						t.Errorf("worker cancellation: %v", err)
					}
				}()
				<-rep.started
				synctest.Wait()
				if pull.calls != 1 {
					t.Fatal("work-pull called again while the only execution slot remains occupied")
				}
				select {
				case <-pull.resumed:
					t.Fatal("work-pull called again while the only execution slot remains occupied")
				default:
				}
				if mode == "cancel_while_full" {
					cancel()
					synctest.Wait()
					if pull.calls != 1 || len(rep.bodies) != 0 {
						t.Fatal("canceled busy worker pulled or reported")
					}
					return
				}
				close(rep.release)
				synctest.Wait()
				select {
				case <-pull.resumed:
				default:
					t.Fatal("work-pull did not resume after execution capacity was released")
				}
				if pull.calls != 2 || len(rep.bodies) != 1 {
					t.Fatal("positive control: released item did not finish before the next pull")
				}
			})
		})
	}
}

func TestWorkerDeduplicatesRedelivery(t *testing.T) {
	x, r, _ := fixture(t)
	w := work("agp.sample.described")
	p := &pullStub{batches: [][]hybrid.WorkItem{{w}, {w}, {w}}, done: make(chan struct{})}
	var mu sync.Mutex
	outcomes := map[string]int{}
	ctx, cancel := context.WithCancel(context.Background())
	worker := &Worker{Puller: p, Executor: x, Concurrency: 2, PollInterval: time.Millisecond, Metrics: NewMetrics(),
		Log: func(_, outcome string) { mu.Lock(); outcomes[outcome]++; mu.Unlock() }}
	errc := make(chan error, 1)
	go func() { errc <- worker.Run(ctx) }()
	<-p.done
	cancel()
	<-errc
	if len(r.bodies) != 1 {
		t.Fatalf("redelivered item re-sent: reports=%d", len(r.bodies))
	}
	if outcomes["duplicate"] != 2 || outcomes["failed"] != 1 {
		t.Fatalf("outcomes %v", outcomes)
	}
}

func TestWorkerConfigBounds(t *testing.T) {
	x, _, _ := fixture(t)
	for _, n := range []int{0, MaxConcurrency + 1} {
		w := &Worker{Puller: &pullStub{done: make(chan struct{})}, Executor: x, Concurrency: n, PollInterval: time.Second}
		if e := w.Run(context.Background()); !errors.Is(e, ErrWorkerConfig) {
			t.Fatalf("concurrency %d accepted", n)
		}
	}
}
