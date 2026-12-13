//go:build integration

package identity_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// northwindTenant is a second tenant, not the Acme claimTenant: the mock must hand back the tenant the login
// form carries, so the session below has to show this id and never claimTenant.
const northwindTenant = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c5f"

const (
	mockImage   = "ghcr.io/navikt/mock-oauth2-server:6.0.2@sha256:b538810afd589d42fbfb856c588c2065eaeed1dc528d6c532972048e67fc2aff"
	valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
)

func TestMockIdPLoginAndCookieFixation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	config, err := os.ReadFile("../../../deploy/local/oidc-mock/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	password, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	valkey, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        valkeyImage,
			ExposedPorts: []string{"6379/tcp"},
			Cmd:          []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = valkey.Terminate(context.Background()) })
	mock, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        mockImage,
			ExposedPorts: []string{"8080/tcp"},
			Env:          map[string]string{"JSON_CONFIG": string(config)},
			WaitingFor:   wait.ForHTTP("/isalive").WithPort("8080/tcp").WithStartupTimeout(45 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mock.Terminate(context.Background()) })
	valkeyHost, err := valkey.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if valkeyHost == "localhost" {
		valkeyHost = "127.0.0.1"
	}
	valkeyPort, err := valkey.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	mockHost, err := mock.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mockHost == "localhost" {
		mockHost = "127.0.0.1"
	}
	mockPort, err := mock.MappedPort(ctx, "8080/tcp")
	if err != nil {
		t.Fatal(err)
	}
	issuer := "http://" + mockHost + ":" + mockPort.Port() + "/local"
	store, err := identity.NewValkeyStore(valkeyHost+":"+valkeyPort.Port(), password, "mock:")
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := oidc.New(oidc.Config{
		Issuer: issuer, ClientID: clientID, SecretName: "oidc-client-secret",
		HTTPClient: &http.Client{Timeout: 10 * time.Second}, Now: time.Now,
	}, secrets.NewLocalStub(map[string][]byte{"oidc-client-secret": []byte("local-dev-secret")}))
	if err != nil {
		t.Fatal(err)
	}
	var base string
	handler := identity.NewHandler(identity.Config{
		IssuerName: "local", PublicBase: func() string { return base },
		IdleTTL: 15 * time.Minute, AbsoluteTTL: 8 * time.Hour, StateTTL: 10 * time.Minute,
	}, identity.Deps{OIDC: adapter, Store: store, Clock: identity.SystemClock(), Audit: &auditLog{}})
	app := httptest.NewUnstartedServer(handler)
	app.StartTLS()
	t.Cleanup(app.Close)
	base = app.URL
	planted := "pre-login-session"
	if err := store.PutSession(ctx, identity.Session{
		ID: planted, TenantID: forgedTenant, PrincipalID: subjectID, CSRF: "planted",
		CreatedAt: time.Now(), AbsoluteExpiry: time.Now().Add(time.Hour), IdleExpiry: time.Now().Add(time.Hour),
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	appClient := app.Client()
	appClient.Jar = jar
	appClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	login, err := appClient.Get(app.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	defer login.Body.Close()
	if login.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(login.Body)
		t.Fatalf("login status = %d body=%s", login.StatusCode, body)
	}
	idpClient := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The mock runs with interactiveLogin (deploy/local/oidc-mock/login.html): submit the admin
	// button's form fields to the authorize URL, as the login page does, instead of a GET.
	authorize, err := idpClient.PostForm(login.Header.Get("Location"), url.Values{
		"username": {subjectID},
		"claims":   {`{"groups":["admin"],"tenant_id":"` + northwindTenant + `"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authorize.Body.Close()
	if authorize.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(authorize.Body)
		t.Fatalf("authorize status = %d body=%s", authorize.StatusCode, body)
	}
	back, err := url.Parse(authorize.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, app.URL+"/auth/callback?code="+url.QueryEscape(back.Query().Get("code"))+"&state="+url.QueryEscape(back.Query().Get("state")), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "ag_session", Value: planted})
	callback, err := appClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer callback.Body.Close()
	if callback.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(callback.Body)
		t.Fatalf("callback status = %d body=%s", callback.StatusCode, body)
	}
	rotated := cookieByName(callback, "ag_session")
	assertSessionCookie(t, rotated)
	if rotated.Value == planted {
		t.Fatal("mock login reused the pre-login session")
	}
	if _, err := store.GetSession(ctx, planted); err == nil {
		t.Fatal("planted session survived mock login")
	}
	session, err := appClient.Get(app.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Body.Close()
	body, _ := io.ReadAll(session.Body)
	if session.StatusCode != http.StatusOK || !strings.Contains(string(body), northwindTenant) || strings.Contains(string(body), claimTenant) || strings.Contains(string(body), forgedTenant) {
		t.Fatalf("session = %d %s", session.StatusCode, body)
	}
}

func randomPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
