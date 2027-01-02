package main

// Unit tests: the SCIM bearer lookup (the scim_tokens table first, then the token directory), its
// pre-auth bound, the optional token directory and the SCIM base URL of a created token's answer.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const scimTableToken = "placeholder-scim-token-table"

// fakeTokenTable answers Resolve from a map of digest to tenant or error; any other digest is ErrTokenUnknown.
type fakeTokenTable map[string]fakeTokenAnswer

type fakeTokenAnswer struct {
	tenant string
	err    error
}

func (f fakeTokenTable) Resolve(_ context.Context, digest string) (string, error) {
	if a, ok := f[digest]; ok {
		return a.tenant, a.err
	}
	return "", scim.ErrTokenUnknown
}

func bearerDigest(token string) string {
	return strings.TrimPrefix(scim.BearerSecretName(token), scimTokenPrefix)
}

// scimUserProbe is a SCIM read that answers 404 (unknown user) once the bearer is admitted, 401 otherwise.
func scimUserProbe(t *testing.T, table fakeTokenTable, tokens, bearer string) int {
	t.Helper()
	comp, _, _ := testComposition(t, func(d *deps) {
		scimOn(tokens, scim.NewMemoryStore(), &scimFakeRevoker{})(d)
		d.scimTokens = table
	})
	return do(comp.handler, scimRequest(http.MethodGet, "/scim/v2/Users"+"/"+principalA, "", bearer)).Code
}

func emptyTokenDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir() + "/scim-tokens"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestScimBearerFromTableAuthenticates : a table token is admitted with an empty token directory.
func TestScimBearerFromTableAuthenticates(t *testing.T) {
	table := fakeTokenTable{bearerDigest(scimTableToken): {tenant: tenantA}}
	if code := scimUserProbe(t, table, emptyTokenDir(t), scimTableToken); code != http.StatusNotFound {
		t.Fatalf("table token refused: %d, want 404 for an unknown user", code)
	}
}

// TestRevokedScimTokenRefused : a revoked table token is refused even though the directory holds it.
func TestRevokedScimTokenRefused(t *testing.T) {
	table := fakeTokenTable{bearerDigest(scimTokenA): {err: scim.ErrTokenRevoked}}
	if code := scimUserProbe(t, table, scimTokens(t), scimTokenA); code != http.StatusUnauthorized {
		t.Fatalf("revoked table token reached the directory: %d", code)
	}
}

var hex64 = regexp.MustCompile(`[0-9a-f]{64}`)

// TestScimTokenStoreFailureRefused : while the table cannot answer no bearer gets in, even one the directory holds, and
// the answer is 503, because nobody can tell whether the bearer is good; one line is logged without a digest. A nil table
// and a token file that cannot be read are the same.
func TestScimTokenStoreFailureRefused(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	table := fakeTokenTable{bearerDigest(scimTokenA): {err: scim.ErrUnavailable}}
	if code := scimUserProbe(t, table, scimTokens(t), scimTokenA); code != http.StatusServiceUnavailable {
		t.Fatalf("a token table that cannot answer: %d, want 503", code)
	}
	if !strings.Contains(logs.String(), "scim token store unavailable") {
		t.Fatalf("store failure not logged: %q", logs.String())
	}
	if hex64.MatchString(logs.String()) {
		t.Fatal("the store failure log carries a digest")
	}
	nilTable := scimBearerLookup{dir: scimTokenDir(scimTokens(t)), slots: make(chan struct{}, 1), wait: time.Second}
	if v, err := nilTable.Get(context.Background(), scim.BearerSecretName(scimTokenA)); !errors.Is(err, scim.ErrUnavailable) {
		t.Fatalf("a nil table: %q %v", v, err)
	}
	unreadable := emptyTokenDir(t)
	if err := os.Mkdir(unreadable+"/"+bearerDigest(scimTokenA), 0o700); err != nil {
		t.Fatal(err)
	}
	if code := scimUserProbe(t, fakeTokenTable{}, unreadable, scimTokenA); code != http.StatusServiceUnavailable {
		t.Fatalf("a token file that cannot be read: %d, want 503", code)
	}
}

// TestScimRefusedBearersLookAlike : an unknown and a revoked bearer get the same 401, byte for byte but for the request
// id, and neither is logged or counted, so nobody learns that a token was once good.
func TestScimRefusedBearersLookAlike(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	requestID := regexp.MustCompile(`"request_id":"[^"]*"`)
	answers := map[string]bool{}
	for _, err := range []error{scim.ErrTokenUnknown, scim.ErrTokenRevoked} {
		comp, _, _ := testComposition(t, func(d *deps) {
			scimOn(emptyTokenDir(t), scim.NewMemoryStore(), &scimFakeRevoker{})(d)
			d.scimTokens = fakeTokenTable{bearerDigest(scimTableToken): {err: err}}
		})
		w := do(comp.handler, scimRequest(http.MethodDelete, "/scim/v2/Users"+"/"+principalA, "", scimTableToken))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%v = %d %s", err, w.Code, w.Body.String())
		}
		answers[fmt.Sprint(w.Header(), requestID.ReplaceAllString(w.Body.String(), ""))] = true
	}
	if len(answers) != 1 || logs.Len() != 0 {
		t.Fatalf("an unknown and a revoked bearer differ: %v, logs %q", answers, logs.String())
	}
}

// TestScimBearerFallsBackToTokenDir : a digest no table row holds goes on to the directory.
func TestScimBearerFallsBackToTokenDir(t *testing.T) {
	if code := scimUserProbe(t, fakeTokenTable{}, scimTokens(t), scimTokenA); code != http.StatusNotFound {
		t.Fatalf("directory token refused: %d", code)
	}
}

// TestScimEnabledWithoutTokensDirStarts : SCIM boots without a token directory and mounts both constructors.
func TestScimEnabledWithoutTokensDirStarts(t *testing.T) {
	dir := t.TempDir()
	env := scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": ""})
	b, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatalf("boot without a token directory refused: %v", err)
	}
	defer b.close()
	if b.deps.cfg.scimTokensDir != "" || b.comp.handlers["shared/identity/scim.NewHandler"] == nil ||
		b.comp.handlers["shared/identity/scim.NewTokenHandler"] == nil {
		t.Fatalf("dir %q, SCIM mounted %v, tokens mounted %v", b.deps.cfg.scimTokensDir,
			b.comp.handlers["shared/identity/scim.NewHandler"] != nil, b.comp.handlers["shared/identity/scim.NewTokenHandler"] != nil)
	}
	if w := do(b.comp.handler, scimRequest(http.MethodGet, "/scim/v2/Users"+"/"+principalA, "", "not-a-provisioned-token")); w.Code != http.StatusServiceUnavailable { // no database answers here
		t.Fatalf("a bearer without a directory and without a database = %d", w.Code)
	}
}

// TestScimBaseURL : CONTROL_API_SCIM_BASE_URL, else the public base plus /scim/v2 when that is a valid
// https base URL, else omitted.
func TestScimBaseURL(t *testing.T) {
	for _, c := range []struct {
		cfg  config
		want string
	}{
		{config{scimBaseURL: "https://scim.example.invalid/scim/v2", publicBase: "https://console.example.invalid"}, "https://scim.example.invalid/scim/v2"},
		{config{publicBase: "https://console.example.invalid/"}, "https://console.example.invalid/scim/v2"},
		{config{}, ""},
	} {
		if got := scimBaseURL(c.cfg); got != c.want {
			t.Fatalf("scim base url precedence: %+v = %q, want %q", c.cfg, got, c.want)
		}
	}
	for _, public := range []string{"http://localhost:3000", "https://console.example.invalid/?x=1", "https://user@console.example.invalid"} {
		if got := scimBaseURL(config{publicBase: public}); got != "" {
			t.Fatalf("unsafe fallback base url: %q gave %q", public, got)
		}
	}
}

// blockingTable blocks every Resolve until release is closed, or until its context ends when untilDone is set.
type blockingTable struct {
	untilDone bool
	release   chan struct{}
	entered   chan bool // true when the call's context carried a deadline
}

func (b *blockingTable) Resolve(ctx context.Context, _ string) (string, error) {
	_, deadline := ctx.Deadline()
	b.entered <- deadline
	if b.untilDone {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-b.release:
			return "", errors.New("released")
		}
	}
	<-b.release
	return "", errors.New("released")
}

// TestScimBearerLookupBounded : the lookup scimHandlerDeps builds holds at most scimResolveSlots table lookups
// in flight (a further bearer is refused without reaching the table) and gives each a deadline.
func TestScimBearerLookupBounded(t *testing.T) {
	table := &blockingTable{release: make(chan struct{}), entered: make(chan bool, 64)}
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(table.release) }) })
	d := &deps{cfg: config{scimEnabled: true}, scimTokens: table, scimStore: scim.NewMemoryStore(), scimRevoker: &scimFakeRevoker{}}
	sd, err := d.scimHandlerDeps()
	if err != nil {
		t.Fatal(err)
	}
	lookup, ok := sd.Secrets.(scimBearerLookup)
	if !ok {
		t.Fatalf("Secrets is %T, not the bearer lookup", sd.Secrets)
	}
	if lookup.wait != scimResolveTimeout || lookup.wait > 2*time.Second {
		t.Fatalf("resolve has no deadline: wait %v", lookup.wait)
	}
	name := scim.BearerSecretName(scimTokenA)
	result := make(chan error, 1)
	// Each lookup carries a deadline: a table that waits for its context returns within the lookup's wait.
	slow := &blockingTable{untilDone: true, release: make(chan struct{}), entered: make(chan bool, 4)}
	t.Cleanup(func() { close(slow.release) })
	bounded := lookup
	bounded.table, bounded.wait = slow, 100*time.Millisecond
	go func() { _, err := bounded.Get(context.Background(), name); result <- err }()
	select {
	case err := <-result:
		if !errors.Is(err, scim.ErrUnavailable) {
			t.Fatalf("a timed-out lookup = %v, want unavailable", err)
		}
		if hadDeadline := <-slow.entered; !hadDeadline {
			t.Fatal("resolve has no deadline: the table's context carried none")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resolve has no deadline: the lookup still waits after 5 s")
	}

	var wg sync.WaitGroup
	for i := 0; i < scimResolveSlots; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = lookup.Get(context.Background(), name) }()
	}
	for i := 0; i < scimResolveSlots; i++ {
		select {
		case <-table.entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d lookups reached the table", i, scimResolveSlots)
		}
	}
	extra := lookup
	extra.wait = 200 * time.Millisecond
	go func() { _, err := extra.Get(context.Background(), name); result <- err }()
	select {
	case <-table.entered:
		t.Fatal("pre-auth lookups unbounded: a lookup beyond the slots reached the table")
	case err := <-result:
		if !errors.Is(err, scim.ErrUnavailable) {
			t.Fatalf("pre-auth lookups unbounded: a lookup beyond the slots = %v, want unavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pre-auth lookups unbounded: a lookup beyond the slots neither refused nor reached the table")
	}
	once.Do(func() { close(table.release) })
	wg.Wait()
}
