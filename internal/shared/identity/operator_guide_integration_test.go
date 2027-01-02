//go:build integration

package identity_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// guideSection8 is the operator guide's procedure for ending one person's sessions while the audit database is down.
func guideSection8(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "operator", "identity-provider.md"))
	if err != nil {
		t.Fatalf("operator guide: %v", err)
	}
	guide := string(raw)
	start := strings.Index(guide, "## 8. End one person's sessions while the audit database is down")
	end := strings.Index(guide, "## 9. Upgrading")
	if start < 0 || end < start {
		t.Fatal("operator guide has no section 8 before section 9")
	}
	return guide[start:end]
}

// guideLua returns the fenced lua block that follows the guide's "save this script as `<name>`".
func guideLua(t *testing.T, section, name string) string {
	t.Helper()
	at := strings.Index(section, "this script as `"+name+"`")
	if at < 0 {
		t.Fatalf("section 8 does not say to save %s", name)
	}
	rest := section[at:]
	open := strings.Index(rest, "```lua\n")
	if open < 0 {
		t.Fatalf("section 8 has no lua block after %s", name)
	}
	body := rest[open+len("```lua\n"):]
	closing := strings.Index(body, "```")
	if closing < 0 {
		t.Fatalf("the lua block of %s is not closed", name)
	}
	return body[:closing]
}

// TestOperatorGuideScriptsEndOnePersonsSessions runs the guide's section 8 as an operator would, on a real Valkey
// with control-api's session namespace: find-principal.lua names only the person's tenant and principal,
// end-sessions.lua ends exactly that person's sessions (records, index keys and set) and returns the count, and the
// step c check, which uses no script, counts the person's keys before and finds none after. Another person in the
// same tenant, one in another tenant and the login principal key stay.
func TestOperatorGuideScriptsEndOnePersonsSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	section := guideSection8(t)
	findScript := guideLua(t, section, "find-principal.lua")
	endScript := guideLua(t, section, "end-sessions.lua")
	scanCheck := regexp.MustCompile(`--scan --pattern "([^"]+)" \| wc -l'`).FindStringSubmatch(section)
	scardCheck := regexp.MustCompile(`SCARD (\S+)'`).FindStringSubmatch(section)
	if scanCheck == nil || scardCheck == nil {
		t.Fatal("section 8 step c has no scan count or SCARD check")
	}

	password, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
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
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	client, err := valkey.New(valkey.Config{Addr: host + ":" + port.Port(), Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	// The mapped port can lag the container's ready line: wait (bounded) for a PING.
	for ready := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if v, err := client.Do(ctx, "PING"); err == nil && v.Str == "PONG" {
			break
		} else if time.Now().After(ready) {
			t.Fatalf("valkey does not answer PING: %v", err)
		}
	}
	store, err := identity.NewValkeyStoreWithClient(client, "session:")
	if err != nil {
		t.Fatal(err)
	}
	do := func(args ...string) valkey.Value {
		t.Helper()
		v, err := client.Do(ctx, args...)
		if err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
		return v
	}
	count := func(v valkey.Value) int64 {
		t.Helper()
		n, ok := v.Int()
		if !ok {
			t.Fatalf("not an integer reply: %+v", v)
		}
		return n
	}
	exists := func(key string) bool { return count(do("EXISTS", key)) == 1 }

	const (
		tenantA, principalA, userA = "018f0000-0000-7000-8000-00000000000a", "018f0000-0000-7000-8000-0000000000a1", "placeholder-user-a"
		principalC, userC          = "018f0000-0000-7000-8000-0000000000c1", "placeholder-user-c"
		tenantB, principalB, userB = "018f0000-0000-7000-8000-00000000000b", "018f0000-0000-7000-8000-0000000000b1", "placeholder-user-b"
	)
	put := func(id, tenant, principal, user string) {
		t.Helper()
		now := time.Now()
		if err := store.PutSession(ctx, identity.Session{
			ID: id, TenantID: tenant, PrincipalID: principal, UserName: user, CSRF: "placeholder-csrf",
			CreatedAt: now, AbsoluteExpiry: now.Add(time.Hour), IdleExpiry: now.Add(time.Hour),
		}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	setOf := func(tenant, principal string) string { return "session:session:set:t/" + tenant + "/p/" + principal }
	indexOf := func(tenant, principal, id string) string {
		return "session:session:t/" + tenant + "/p/" + principal + "/" + id
	}
	recordOf := func(id string) string { return "session:session:id:" + id }

	// Person A has three sessions: one in both indexes, one only in the legacy index keys, one only in the set (the
	// store writes both indexes).
	for _, id := range []string{"SESSION-A1", "SESSION-A2", "SESSION-A3"} {
		put(id, tenantA, principalA, userA)
	}
	do("SREM", setOf(tenantA, principalA), "SESSION-A2")
	do("DEL", indexOf(tenantA, principalA, "SESSION-A3"))
	// Person C, in the same tenant, and person B, in another tenant, keep every key.
	put("SESSION-C1", tenantA, principalC, userC)
	put("SESSION-B1", tenantB, principalB, userB)
	loginKey := "session:opaque:" + identity.LoginPrincipalKey("https://idp.example.invalid/realm", "placeholder-subject")
	if err := store.PutOpaque(ctx, identity.LoginPrincipalKey("https://idp.example.invalid/realm", "placeholder-subject"), principalA, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !exists(loginKey) {
		t.Fatalf("the login principal key is not %s", loginKey)
	}

	stepC := func() (scanned, members int64) {
		t.Helper()
		person := strings.NewReplacer("<tenant>", tenantA, "<principal>", principalA)
		pattern := person.Replace(scanCheck[1])
		cursor := "0"
		for {
			page := do("SCAN", cursor, "MATCH", pattern, "COUNT", "1000")
			cursor = page.Items[0].Str
			scanned += int64(len(page.Items[1].Items))
			if cursor == "0" {
				break
			}
		}
		return scanned, count(do("SCARD", person.Replace(scardCheck[1])))
	}
	if scanned, members := stepC(); scanned != 2 || members != 2 {
		t.Fatalf("step c before step b counts %d index keys and %d set members, want 2 and 2", scanned, members)
	}

	load := func(script string) string {
		t.Helper()
		sha := do("SCRIPT", "LOAD", script).Str
		if sha == "" {
			t.Fatal("SCRIPT LOAD returned no sha")
		}
		return sha
	}
	findSHA, endSHA := load(findScript), load(endScript)

	found := do("EVALSHA", findSHA, "0", userA)
	var pairs []string
	for _, item := range found.Items {
		pairs = append(pairs, item.Str)
	}
	sort.Strings(pairs)
	if want := []string{tenantA + " " + principalA}; strings.Join(pairs, "|") != strings.Join(want, "|") {
		t.Fatalf("find-principal.lua returned %q, want only %q", pairs, want)
	}

	keysBefore := count(do("DBSIZE"))
	_, err = client.Do(ctx, "EVALSHA", endSHA, "0", "*", principalA)
	var reply *valkey.ReplyError
	if !errors.As(err, &reply) || !strings.Contains(reply.Msg, "pass the tenant id and the principal id") {
		t.Fatalf("end-sessions.lua with a pattern for an id: err %v, want its refusal", err)
	}
	if keys := count(do("DBSIZE")); keys != keysBefore {
		t.Fatalf("end-sessions.lua refused its arguments but the key count went from %d to %d", keysBefore, keys)
	}

	ended := count(do("EVALSHA", endSHA, "0", tenantA, principalA))
	survivors := []string{
		recordOf("SESSION-C1"), indexOf(tenantA, principalC, "SESSION-C1"), setOf(tenantA, principalC),
		recordOf("SESSION-B1"), indexOf(tenantB, principalB, "SESSION-B1"), setOf(tenantB, principalB), loginKey,
	}
	for _, key := range survivors {
		if !exists(key) {
			t.Fatalf("end-sessions.lua deleted %s, which is not the person's session", key)
		}
	}
	if ended != 3 {
		t.Fatalf("end-sessions.lua returned %d, want 3 (every session of the person)", ended)
	}
	for _, id := range []string{"SESSION-A1", "SESSION-A2", "SESSION-A3"} {
		if exists(recordOf(id)) {
			t.Fatalf("session record %s survives end-sessions.lua", id)
		}
		if exists(indexOf(tenantA, principalA, id)) {
			t.Fatalf("index key of %s survives end-sessions.lua", id)
		}
	}
	if exists(setOf(tenantA, principalA)) {
		t.Fatal("the person's session set survives end-sessions.lua")
	}
	if scanned, members := stepC(); scanned != 0 || members != 0 {
		t.Fatalf("step c after step b counts %d index keys and %d set members, want 0 and 0", scanned, members)
	}
	if ended := count(do("EVALSHA", endSHA, "0", tenantA, principalA)); ended != 0 {
		t.Fatalf("end-sessions.lua a second time returned %d, want 0", ended)
	}
}
