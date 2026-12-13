package object

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeS3 keeps PUT bodies and their x-amz-meta-* headers and returns them on GET, as S3 and
// MinIO do with user metadata.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	meta    map[string]http.Header
	signed  map[string]string // the SignedHeaders of each PUT
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[r.URL.Path] = body
		meta := http.Header{}
		for name, values := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-amz-meta-") {
				meta[name] = values
			}
		}
		f.meta[r.URL.Path] = meta
		auth := r.Header.Get("Authorization")
		if i := strings.Index(auth, "SignedHeaders="); i >= 0 {
			f.signed[r.URL.Path] = strings.SplitN(auth[i+len("SignedHeaders="):], ",", 2)[0]
		}
	case http.MethodGet:
		body, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		for name, values := range f.meta[r.URL.Path] {
			w.Header()[name] = values
		}
		_, _ = w.Write(body)
	}
}

// TestPutRecordsAndGetReportsClassification: Put stores the object's classification
// label as signed object metadata and Get reports it back, so a reader (the hitl arguments
// withhold gate) can check the label the writer recorded; an object stored without a label
// reports none, and a label that is not a short ASCII token is refused before any request.
func TestPutRecordsAndGetReportsClassification(t *testing.T) {
	fake := &fakeS3{objects: map[string][]byte{}, meta: map[string]http.Header{}, signed: map[string]string{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store, err := New(server.URL, "tenant-objects", "access", "secret")
	if err != nil {
		t.Fatal(err)
	}
	put := func(key, label string, body []byte) error {
		sum := sha256.Sum256(body)
		return store.Put(ObjectRef{TenantID: tenantA, Key: key, SHA256: hex.EncodeToString(sum[:]), Classification: label, Encryption: "AES256"}, body)
	}
	for _, label := range []string{"confidential", "INTERNAL", "secret"} {
		key := "approvals/" + strings.ToLower(label) + ".json"
		if err = put(key, label, []byte(`{"a":1}`)); err != nil {
			t.Fatalf("put %q: %v", label, err)
		}
		ref, body, err := store.Get(tenantA, "tenants/"+tenantA+"/"+key)
		if err != nil || ref.Classification != label || string(body) != `{"a":1}` {
			t.Fatalf("get %q: %+v %q %v", label, ref, body, err)
		}
		fake.mu.Lock()
		signed := fake.signed["/tenant-objects/tenants/"+tenantA+"/"+key]
		fake.mu.Unlock()
		if !strings.Contains(signed, classificationMeta) {
			t.Fatalf("classification header not signed: %q", signed)
		}
	}
	if err = put("approvals/unlabeled.json", "", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if ref, _, err := store.Get(tenantA, "tenants/"+tenantA+"/approvals/unlabeled.json"); err != nil || ref.Classification != "" {
		t.Fatalf("unlabeled object reported %+v %v", ref, err)
	}
	fake.mu.Lock()
	before := len(fake.objects)
	fake.mu.Unlock()
	for _, bad := range []string{"secret\r\nx-amz-meta-classification: public", "con fidential", "ünicode", "-lead", strings.Repeat("a", 65)} {
		if err := put("approvals/bad.json", bad, []byte(`{}`)); err == nil {
			t.Fatalf("label %q accepted", bad)
		}
	}
	fake.mu.Lock()
	after := len(fake.objects)
	fake.mu.Unlock()
	if after != before {
		t.Fatal("a refused label reached the store")
	}
}
