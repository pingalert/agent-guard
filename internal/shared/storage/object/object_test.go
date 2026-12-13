package object

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const tenantA = "01999999-0000-7000-8000-000000000001"

func TestTenantKeyPrefix(t *testing.T) {
	key, err := TenantKey(tenantA, "datasets/gold.csv")
	if err != nil {
		t.Fatal(err)
	}
	if key != "tenants/"+tenantA+"/datasets/gold.csv" {
		t.Fatalf("key = %q", key)
	}
	if _, err := TenantKey("not-a-tenant", "a"); err == nil {
		t.Fatal("accepted a non-uuid tenant")
	}
	if _, err := TenantKey("01999999-0000-7000-8000-00000000000A", "a"); err == nil {
		t.Fatal("accepted an uppercase tenant id")
	}
}

func TestObjectKeyRejectsTraversalAndEncodedTraversal(t *testing.T) {
	for _, rel := range []string{
		"",
		"/abs",
		"../secret",
		"datasets/../../secret",
		"datasets/..",
		`datasets\secret`,
		"datasets//secret",
		"datasets/%2e%2e/secret",
		"datasets/%2E%2E/secret",
		"datasets/%2fsecret",
		"datasets/%252e%252e/secret",
		"datasets/foo%00bar",
		".",
		"..",
	} {
		if _, err := TenantKey(tenantA, rel); err == nil {
			t.Fatalf("accepted %q", rel)
		}
	}
}

func TestPresignRequiresSSEAndChecksum(t *testing.T) {
	good := PresignRequest{
		TenantID:       tenantA,
		RelativeKey:    "datasets/gold.csv",
		ContentType:    "text/csv",
		ContentLength:  32,
		ChecksumSHA256: strings.Repeat("ab", 32),
		SSE:            "AES256",
		Expiry:         5 * time.Minute,
	}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*PresignRequest){
		func(r *PresignRequest) { r.SSE = "" },
		func(r *PresignRequest) { r.SSE = "none" },
		func(r *PresignRequest) { r.ChecksumSHA256 = "" },
		func(r *PresignRequest) { r.ChecksumSHA256 = "zz" },
		func(r *PresignRequest) { r.ContentType = "" },
		func(r *PresignRequest) { r.ContentLength = 0 },
		func(r *PresignRequest) { r.Expiry = 0 },
		func(r *PresignRequest) { r.Expiry = 16 * time.Minute },
		func(r *PresignRequest) { r.RelativeKey = "../secret" },
	} {
		req := good
		mutate(&req)
		if err := req.Validate(); err == nil {
			t.Fatal("accepted an incomplete presign request")
		}
	}
}

// AWS documentation example credentials ("Authenticating Requests: Using Query
// Parameters (AWS Signature Version 4)"); they are public test values.
const (
	exampleAccess = "AKIAIOSFODNN7EXAMPLE"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func TestPresignSignerMatchesAWSKnownAnswer(t *testing.T) {
	store, err := NewWithConfig(Config{Endpoint: "https://examplebucket.s3.amazonaws.com", Bucket: "examplebucket", AccessKey: exampleAccess, SecretKey: exampleSecret})
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	got := store.presignURL("GET", target, map[string]string{"host": target.Host}, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC), 86400*time.Second)
	want := "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if got != want {
		t.Fatalf("presigned URL\n got %s\nwant %s", got, want)
	}
}

func goodPresign() PresignRequest {
	return PresignRequest{
		TenantID:       tenantA,
		RelativeKey:    "datasets/gold.csv",
		ContentType:    "text/csv",
		ContentLength:  32,
		ChecksumSHA256: strings.Repeat("ab", 32),
		SSE:            "AES256",
		Expiry:         5 * time.Minute,
	}
}

func TestPresignUploadKnownAnswer(t *testing.T) {
	store, err := New("https://objects.example.org", "tenant-objects", exampleAccess, exampleSecret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	upload, err := store.PresignUpload(goodPresign())
	if err != nil {
		t.Fatal(err)
	}
	// Vector derived by an independent Python SigV4 implementation that also
	// reproduces the AWS documentation vector above.
	want := "https://objects.example.org/tenant-objects/tenants/01999999-0000-7000-8000-000000000001/datasets/gold.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260928%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260928T120000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bx-amz-checksum-sha256%3Bx-amz-server-side-encryption&X-Amz-Signature=7493c5665a7f2efdb519811574e04235a573df11ae6229245be3ae71404634c2"
	if upload.URL != want {
		t.Fatalf("presigned URL\n got %s\nwant %s", upload.URL, want)
	}
	if upload.Method != "PUT" || upload.Key != "tenants/"+tenantA+"/datasets/gold.csv" || !upload.ExpiresAt.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("upload = %#v", upload)
	}
	wantHeaders := map[string]string{
		"Content-Type":                 "text/csv",
		"Content-Length":               "32",
		"X-Amz-Checksum-Sha256":        "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=",
		"X-Amz-Server-Side-Encryption": "AES256",
	}
	if len(upload.Headers) != len(wantHeaders) {
		t.Fatalf("headers = %v", upload.Headers)
	}
	for name, value := range wantHeaders {
		if upload.Headers[name] != value {
			t.Fatalf("header %s = %q, want %q", name, upload.Headers[name], value)
		}
	}
}

func TestPresignUploadRejectsInvalidRequests(t *testing.T) {
	store, err := New("https://objects.example.org", "tenant-objects", exampleAccess, exampleSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*PresignRequest){
		func(r *PresignRequest) { r.SSE = "" },
		func(r *PresignRequest) { r.ChecksumSHA256 = "" },
		func(r *PresignRequest) { r.Expiry = 16 * time.Minute },
		func(r *PresignRequest) { r.Expiry = 500 * time.Millisecond },
		func(r *PresignRequest) { r.Expiry = 90*time.Second + time.Millisecond },
		func(r *PresignRequest) { r.ContentLength = maxPresignContentLength + 1 },
		func(r *PresignRequest) { r.ContentType = "text/csv\r\nx-amz-acl: public-read" },
		func(r *PresignRequest) { r.RelativeKey = "../other" },
		func(r *PresignRequest) { r.TenantID = "not-a-tenant" },
	} {
		req := goodPresign()
		mutate(&req)
		if upload, err := store.PresignUpload(req); err == nil || upload.URL != "" {
			t.Fatalf("presigned an invalid request %+v", req)
		}
	}
}

func TestPresignedUploadRedactsURL(t *testing.T) {
	store, err := New("https://objects.example.org", "tenant-objects", exampleAccess, exampleSecret)
	if err != nil {
		t.Fatal(err)
	}
	upload, err := store.PresignUpload(goodPresign())
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		text := fmt.Sprintf(format, upload)
		if strings.Contains(text, "X-Amz-Signature") || strings.Contains(text, exampleAccess) || strings.Contains(text, tenantA) {
			t.Fatalf("%s leaked presigned URL material: %s", format, text)
		}
	}
}

func TestEndpointPlainHTTPAllowlist(t *testing.T) {
	cases := []struct {
		endpoint string
		plain    []string
		ok       bool
	}{
		{"https://objects.example.org", nil, true},
		{"https://minio:9000", nil, true},
		{"http://127.0.0.1:9000", nil, true},
		{"http://127.0.0.2:9000", nil, true},
		{"http://localhost:9000", nil, true},
		{"http://[::1]:9000", nil, true},
		{"http://minio:9000", nil, false},
		{"http://minio:9000", []string{"minio"}, true},
		{"http://MINIO:9000", []string{"minio"}, true},
		{"http://minio.example.org:9000", []string{"minio"}, false},
		{"http://objects.example.org", nil, false},
		{"http://objects.example.org", []string{"objects.example.org"}, false},
		{"http://10.0.0.5:9000", []string{"10.0.0.5"}, false},
		{"http://169.254.169.254", []string{"169.254.169.254"}, false},
		{"https://169.254.169.254", nil, false},
		{"https://metadata.google.internal", nil, false},
		{"http://metadata:80", []string{"metadata"}, false},
		{"http://minio:9000", []string{""}, false},
		{"http://minio:9000", []string{"minio", "bad host"}, false},
		{"ftp://minio:9000", []string{"minio"}, false},
		{"https://user:pass@objects.example.org", nil, false},
	}
	for _, c := range cases {
		_, err := NewWithConfig(Config{Endpoint: c.endpoint, Bucket: "tenant-objects", AccessKey: "a", SecretKey: "s", PlainHTTPHosts: c.plain})
		if (err == nil) != c.ok {
			t.Fatalf("endpoint %q plain %q: err=%v, want ok=%v", c.endpoint, c.plain, err, c.ok)
		}
	}
}

// The shipped local topology (values-local.yaml endpoint, compose service
// "minio") must be constructible once the service name is declared in the
// local/CI plain-http allowlist, and must still be refused without it.
func TestLocalTopologyEndpointAccepted(t *testing.T) {
	endpoint := objectStoreEndpoint(t, "../../../../deploy/helm/platform/values-local.yaml")
	if endpoint != "http://minio:9000" {
		t.Fatalf("values-local objectStore.endpoint = %q", endpoint)
	}
	compose, err := os.ReadFile("../../../../deploy/local/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "\n  minio:\n") {
		t.Fatal("compose no longer defines the minio service")
	}
	if _, err := New(endpoint, "tenant-objects", "a", "s"); err == nil {
		t.Fatal("plain-http service name accepted without an explicit allowlist")
	}
	if _, err := NewWithConfig(Config{Endpoint: endpoint, Bucket: "tenant-objects", AccessKey: "a", SecretKey: "s", PlainHTTPHosts: []string{"minio"}}); err != nil {
		t.Fatalf("local topology endpoint rejected: %v", err)
	}
}

func objectStoreEndpoint(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	inBlock := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "objectStore:" {
			inBlock = true
			continue
		}
		if inBlock && !strings.HasPrefix(line, " ") {
			break
		}
		if inBlock && strings.HasPrefix(strings.TrimSpace(line), "endpoint:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "endpoint:"))
		}
	}
	t.Fatalf("no objectStore.endpoint in %s", path)
	return ""
}
