package object

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// lockS3 answers the three requests adds: the Object Lock configuration, the version listing and the
// version delete. It records every request as "METHOD path?query" and each request's Authorization header.
type lockS3 struct {
	mu         sync.Mutex
	requests   []string
	signed     []bool
	configCode int
	config     string
	listing    string
	deleteCode int
}

func (f *lockS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	f.signed = append(f.signed, strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 "))
	switch {
	case r.Method == http.MethodGet && r.URL.RawQuery == "object-lock=":
		w.WriteHeader(f.configCode)
		_, _ = w.Write([]byte(f.config))
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.RawQuery, "max-keys=1000&prefix="):
		_, _ = w.Write([]byte(f.listing))
	case r.Method == http.MethodDelete:
		w.WriteHeader(f.deleteCode)
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

func (f *lockS3) store(t *testing.T) *Store {
	t.Helper()
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	store, err := New(server.URL, "archive", "access", "secret")
	if err != nil {
		t.Fatal(err)
	}
	return store
}

const lockXML = `<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
	`<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>365</Days></DefaultRetention></Rule></ObjectLockConfiguration>`

func TestObjectLockConfiguration(t *testing.T) {
	fake := &lockS3{configCode: 200, config: lockXML}
	got, err := fake.store(t).ObjectLockConfiguration()
	if err != nil || !got.Enabled || got.Mode != "COMPLIANCE" || got.Days != 365 || got.Years != 0 || got.RetentionDays() != 365 {
		t.Fatalf("config = %+v: %v", got, err)
	}
	if len(fake.requests) != 1 || fake.requests[0] != "GET /archive?object-lock=" || !fake.signed[0] {
		t.Fatalf("requests = %v signed %v, want one signed GET /archive?object-lock=", fake.requests, fake.signed)
	}
	years := &lockS3{configCode: 200, config: strings.Replace(strings.Replace(lockXML, "<Days>365</Days>", "<Years>2</Years>", 1), "COMPLIANCE", "GOVERNANCE", 1)}
	got, err = years.store(t).ObjectLockConfiguration()
	if err != nil || got.Mode != "GOVERNANCE" || got.Years != 2 || got.RetentionDays() != 730 {
		t.Fatalf("years config = %+v: %v", got, err)
	}
	bare := &lockS3{configCode: 200, config: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`}
	got, err = bare.store(t).ObjectLockConfiguration()
	if err != nil || !got.Enabled || got.Mode != "" || got.RetentionDays() != 0 {
		t.Fatalf("no-rule config = %+v: %v", got, err)
	}
}

func TestObjectLockConfigurationNotConfigured(t *testing.T) {
	missing := &lockS3{configCode: 404, config: `<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>`}
	if _, err := missing.store(t).ObjectLockConfiguration(); !errors.Is(err, ErrObjectLockNotConfigured) {
		t.Fatalf("404 ObjectLockConfigurationNotFoundError = %v, want ErrObjectLockNotConfigured", err)
	}
	for _, c := range []struct {
		code int
		body string
	}{{404, `<Error><Code>NoSuchBucket</Code></Error>`}, {403, `<Error><Code>AccessDenied</Code></Error>`}, {500, ""}, {200, "not xml"}} {
		fake := &lockS3{configCode: c.code, config: c.body}
		_, err := fake.store(t).ObjectLockConfiguration()
		if err == nil || errors.Is(err, ErrObjectLockNotConfigured) {
			t.Fatalf("status %d %q = %v, want a plain error, not ErrObjectLockNotConfigured", c.code, c.body, err)
		}
	}
}

const (
	lockKey  = "tenants/" + tenantA + "/audit-archive/2025/11/000000000000-00000000000000000001.json"
	otherKey = lockKey + ".bak"
)

func versionsXML(key string) string {
	return `<ListVersionsResult><IsTruncated>false</IsTruncated>` +
		`<Version><Key>` + key + `</Key><VersionId>v2</VersionId></Version>` +
		`<Version><Key>` + key + `</Key><VersionId>v1</VersionId></Version>` +
		`<DeleteMarker><Key>` + key + `</Key><VersionId>m1</VersionId></DeleteMarker>` +
		`<Version><Key>` + otherKey + `</Key><VersionId>x1</VersionId></Version></ListVersionsResult>`
}

func deletes(fake *lockS3) []string {
	var out []string
	for _, r := range fake.requests {
		if strings.HasPrefix(r, "DELETE ") {
			out = append(out, r[strings.Index(r, "versionId="):])
		}
	}
	return out
}

func TestDeleteAllVersions(t *testing.T) {
	fake := &lockS3{listing: versionsXML(lockKey), deleteCode: 204}
	if err := fake.store(t).DeleteAllVersions(tenantA, lockKey); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(deletes(fake), ","); got != "versionId=m1,versionId=v1,versionId=v2" {
		t.Fatalf("deleted %q, want every version and the marker of the exact key, and no other key's", got)
	}
	absent := &lockS3{listing: `<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>`, deleteCode: 204}
	if err := absent.store(t).DeleteAllVersions(tenantA, lockKey); err != nil || len(deletes(absent)) != 0 {
		t.Fatalf("absent key: err %v deletes %v, want none", err, deletes(absent))
	}
	gone := &lockS3{listing: versionsXML(lockKey), deleteCode: 404}
	if err := gone.store(t).DeleteAllVersions(tenantA, lockKey); err != nil {
		t.Fatalf("a version that vanished between list and delete = %v, want nil", err)
	}
}

func TestDeleteAllVersionsLocked(t *testing.T) {
	fake := &lockS3{listing: versionsXML(lockKey), deleteCode: 403}
	if err := fake.store(t).DeleteAllVersions(tenantA, lockKey); !errors.Is(err, ErrObjectLocked) {
		t.Fatalf("403 on delete = %v, want ErrObjectLocked", err)
	}
	if n := len(deletes(fake)); n != 1 {
		t.Fatalf("%d delete requests after the first refusal, want 1", n)
	}
	broken := &lockS3{listing: versionsXML(lockKey), deleteCode: 500}
	if err := broken.store(t).DeleteAllVersions(tenantA, lockKey); err == nil || errors.Is(err, ErrObjectLocked) {
		t.Fatalf("500 on delete = %v, want a plain error", err)
	}
}

func TestDeleteAllVersionsRefusals(t *testing.T) {
	fake := &lockS3{listing: versionsXML(lockKey), deleteCode: 204}
	store := fake.store(t)
	const foreign = "01999999-0000-7000-8000-000000000002"
	for _, c := range []struct{ tenant, key string }{
		{foreign, lockKey}, {tenantA, "tenants/" + foreign + "/x.json"}, {tenantA, "tenants/" + tenantA + "/../x.json"}, {"not-a-tenant", "tenants/not-a-tenant/x.json"},
	} {
		if err := store.DeleteAllVersions(c.tenant, c.key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s %s = %v, want ErrNotFound", c.tenant, c.key, err)
		}
	}
	if len(fake.requests) != 0 {
		t.Fatalf("refused keys sent %v", fake.requests)
	}
	truncated := &lockS3{listing: `<ListVersionsResult><IsTruncated>true</IsTruncated></ListVersionsResult>`, deleteCode: 204}
	if err := truncated.store(t).DeleteAllVersions(tenantA, lockKey); err == nil || len(deletes(truncated)) != 0 {
		t.Fatalf("a truncated listing = %v, deletes %v; want an error and no delete", err, deletes(truncated))
	}
}
