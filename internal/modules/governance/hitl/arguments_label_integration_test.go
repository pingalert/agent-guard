//go:build integration

package hitl

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// s3Fake keeps PUT bodies and their user metadata and returns both on GET, as S3 and MinIO do.
type s3Fake struct {
	mu   sync.Mutex
	body map[string][]byte
	meta map[string]string // x-amz-meta-classification per path
}

func (f *s3Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		raw, _ := io.ReadAll(r.Body)
		f.body[r.URL.Path], f.meta[r.URL.Path] = raw, r.Header.Get("X-Amz-Meta-Classification")
	case http.MethodGet:
		raw, ok := f.body[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if label := f.meta[r.URL.Path]; label != "" {
			w.Header().Set("X-Amz-Meta-Classification", label)
		}
		_, _ = w.Write(raw)
	}
}

// TestArgumentsGateReadsTheLabelTheStoreRecorded: over the S3 object store, create
// records the envelope's canonical first classification as the object's label, Get reports it,
// and the arguments withhold gate checks it: the stored label of a public call is public and the
// arguments are served; the same object relabelled confidential in the store is withheld
// classification_withheld, and an unknown label classification_unknown.
func TestArgumentsGateReadsTheLabelTheStoreRecorded(t *testing.T) {
	s := mustStack(t)
	fake := &s3Fake{body: map[string][]byte{}, meta: map[string]string{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store, err := object.New(server.URL, "tenant-objects", "access", "secret")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithObjects(store))...))
	run := newID(t)
	var body map[string]any
	if err = json.Unmarshal(s.createBody(t, "rf_s3label", 1, run), &body); err != nil {
		t.Fatal(err)
	}
	inv := body["invocation"].(map[string]any)
	inv["arguments"] = map[string]any{"refund_id": "rf_s3label", "note": "S3LABELSENTINEL"}
	inv["envelope"].(map[string]any)["classification"] = []any{"PUBLIC"}
	body["risk_score"] = 100
	rec := serve(t, h, filerCtx(t, s.fx.TenantID, s.fx.Requester, "agent-owner", "args-"+run), http.MethodPost, "/v1/approvals", body)
	wantStatus(t, rec, http.StatusCreated, "")
	created := decodeRequest(t, rec)
	path := "/tenant-objects/" + created.ArgsRef
	fake.mu.Lock()
	recorded := fake.meta[path]
	fake.mu.Unlock()
	if recorded != "public" {
		t.Fatalf("recorded label %q, want the canonical envelope classification public", recorded)
	}
	for label, want := range map[string]string{"public": "", "confidential": WithheldClassification, "restricted": WithheldUnknown} {
		fake.mu.Lock()
		fake.meta[path] = label
		fake.mu.Unlock()
		rec := s.getArguments(t, h, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusOK, "")
		view := decodeArguments(t, rec.Body.Bytes())
		if want == "" {
			if view.State != ArgsRedacted || !strings.Contains(rec.Body.String(), "S3LABELSENTINEL") {
				t.Fatalf("label %q view = %s", label, rec.Body.String())
			}
			continue
		}
		if view.State != ArgsWithheld || view.WithheldReason == nil || *view.WithheldReason != want || strings.Contains(rec.Body.String(), "S3LABELSENTINEL") {
			t.Fatalf("label %q view = %s", label, rec.Body.String())
		}
	}
}
