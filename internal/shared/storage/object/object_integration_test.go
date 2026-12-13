//go:build integration

package object

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const fixtureImage = "ent-harness/minio-fixture:RELEASE.2025-09-07T16-13-09Z"

type minioFixture struct {
	port, access, secret string
}

// startMinIO runs the source-built MinIO fixture with KMS-backed SSE on a
// random loopback port and waits until it is live.
func startMinIO(t *testing.T) minioFixture {
	t.Helper()
	if exec.Command("docker", "image", "inspect", fixtureImage).Run() != nil {
		t.Fatal("source-built MinIO fixture image is not loaded")
	}
	access := "fixture" + hexString(8)
	secret := hexString(24)
	kms := make([]byte, 32)
	if _, err := rand.Read(kms); err != nil {
		t.Fatal(err)
	}
	name := "agent-guard-object-" + hexString(6)
	run := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::9000", "-e", "MINIO_ROOT_USER="+access, "-e", "MINIO_ROOT_PASSWORD="+secret, "-e", "MINIO_KMS_SECRET_KEY=object-store:"+base64.StdEncoding.EncodeToString(kms), fixtureImage, "server", "/data", "--address", ":9000")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("start minio: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	port := publishedPort(t, name)
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, err := http.Get("http://127.0.0.1:" + port + "/minio/health/live")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("minio not ready: %s", logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return minioFixture{port: port, access: access, secret: secret}
}

func assertTenantIsolation(t *testing.T, store *Store, stored string, body []byte) {
	t.Helper()
	const tenantB = "01999999-0000-7000-8000-000000000002"
	_, _, foreign := store.Get(tenantB, stored)
	_, _, missing := store.Get(tenantA, "tenants/"+tenantA+"/datasets/missing.csv")
	if !errors.Is(foreign, ErrNotFound) || !errors.Is(missing, ErrNotFound) || foreign.Error() != missing.Error() {
		t.Fatalf("foreign=%v missing=%v", foreign, missing)
	}
	if strings.Contains(foreign.Error(), tenantA) || strings.Contains(foreign.Error(), tenantB) {
		t.Fatal("not-found error leaked a tenant id")
	}
	got, payload, err := store.Get(tenantA, stored)
	if err != nil || string(payload) != string(body) || got.SHA256 != sha256HexOf(body) {
		t.Fatalf("owner read: %v %q", err, payload)
	}
}

func TestTenantBGetTenantAObjectReturns404(t *testing.T) {
	minio := startMinIO(t)
	store, err := New("http://127.0.0.1:"+minio.port, "tenant-objects", minio.access, minio.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		t.Fatal(err)
	}
	body := []byte("tenant-a-object")
	if err := store.Put(ObjectRef{TenantID: tenantA, Key: "datasets/gold.csv", SHA256: sha256HexOf(body), Encryption: "AES256"}, body); err != nil {
		t.Fatal(err)
	}
	stored, err := TenantKey(tenantA, "datasets/gold.csv")
	if err != nil {
		t.Fatal(err)
	}
	assertTenantIsolation(t, store, stored, body)
}

// TestTenantBGetTenantAObjectReturns404AfterPresignedUpload uses the shipped
// local topology endpoint (values-local.yaml http://minio:9000, the compose
// service name) with "minio" declared in the plain-http allowlist. The
// test process is outside the compose network, so a dialer resolves the
// service name to the fixture's loopback port; the request Host header, the
// SigV4 signature, and the presigned URL all carry "minio:9000".
func TestTenantBGetTenantAObjectReturns404AfterPresignedUpload(t *testing.T) {
	minio := startMinIO(t)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "minio:9000" {
			return nil, fmt.Errorf("unexpected dial %s", addr)
		}
		return dialer.DialContext(ctx, network, "127.0.0.1:"+minio.port)
	}}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	store, err := NewWithConfig(Config{Endpoint: "http://minio:9000", Bucket: "tenant-objects", AccessKey: minio.access, SecretKey: minio.secret, PlainHTTPHosts: []string{"minio"}, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		t.Fatal(err)
	}
	body := []byte("tenant-a-presigned-object")
	request := PresignRequest{TenantID: tenantA, RelativeKey: "datasets/presigned.csv", ContentType: "text/csv", ContentLength: int64(len(body)), ChecksumSHA256: sha256HexOf(body), SSE: "AES256", Expiry: 2 * time.Minute}
	upload, err := store.PresignUpload(request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(upload.URL, "http://minio:9000/tenant-objects/tenants/"+tenantA+"/datasets/presigned.csv?") {
		t.Fatal("presigned URL is not tenant-prefixed on the local service endpoint")
	}
	put := func(url string, payload []byte, drop string) int {
		t.Helper()
		req, err := http.NewRequest(upload.Method, url, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range upload.Headers {
			if name != drop && name != "Content-Length" {
				req.Header.Set(name, value)
			}
		}
		req.ContentLength = int64(len(payload))
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		t.Logf("presigned PUT (drop=%q, bytes=%d) -> %d", drop, len(payload), response.StatusCode)
		return response.StatusCode
	}
	tampered := bytes.ToUpper(body)
	if code := put(upload.URL, tampered, ""); code == http.StatusOK {
		t.Fatal("presigned PUT accepted a body that does not match the signed checksum")
	}
	if code := put(upload.URL, append(append([]byte{}, body...), '!'), ""); code == http.StatusOK {
		t.Fatal("presigned PUT accepted a body longer than the signed length")
	}
	if code := put(upload.URL, body, "X-Amz-Server-Side-Encryption"); code == http.StatusOK {
		t.Fatal("presigned PUT accepted a request without the signed SSE header")
	}
	if code := put(strings.Replace(upload.URL, "presigned.csv", "other.csv", 1), body, ""); code == http.StatusOK {
		t.Fatal("presigned PUT accepted a different key")
	}
	expiredStore := *store
	expiredStore.now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
	expired, err := expiredStore.PresignUpload(request)
	if err != nil {
		t.Fatal(err)
	}
	if code := put(expired.URL, body, ""); code == http.StatusOK {
		t.Fatal("expired presigned PUT accepted")
	}
	if code := put(upload.URL, body, ""); code != http.StatusOK {
		t.Fatalf("presigned PUT status %d", code)
	}
	anonymous, err := client.Get("http://minio:9000/" + "tenant-objects/" + upload.Key)
	if err != nil {
		t.Fatal(err)
	}
	anonymous.Body.Close()
	if anonymous.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous read status %d; bucket must not be public", anonymous.StatusCode)
	}
	got, _, err := store.Get(tenantA, upload.Key)
	if err != nil || got.Encryption != "AES256" {
		t.Fatalf("uploaded object encryption=%q err=%v", got.Encryption, err)
	}
	assertTenantIsolation(t, store, upload.Key, body)
}

func publishedPort(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("docker", "port", name, "9000/tcp").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	mapping := strings.TrimSpace(string(out))
	return mapping[strings.LastIndex(mapping, ":")+1:]
}

func hexString(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func sha256HexOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// TestClassificationRoundTripsThroughMinIO: the classification label Put records is
// what Get reports from a real S3 implementation; an object without one reports none.
func TestClassificationRoundTripsThroughMinIO(t *testing.T) {
	minio := startMinIO(t)
	store, err := New("http://127.0.0.1:"+minio.port, "tenant-objects", minio.access, minio.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"envelope":{}}`)
	for key, label := range map[string]string{"approvals/labeled.json": "confidential", "approvals/upper.json": "INTERNAL", "approvals/none.json": ""} {
		if err := store.Put(ObjectRef{TenantID: tenantA, Key: key, SHA256: sha256HexOf(body), Classification: label, Encryption: "AES256"}, body); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
		stored, _ := TenantKey(tenantA, key)
		ref, payload, err := store.Get(tenantA, stored)
		if err != nil || ref.Classification != label || string(payload) != string(body) {
			t.Fatalf("get %s: %+v %v", key, ref, err)
		}
	}
}
