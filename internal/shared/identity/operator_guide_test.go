package identity

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// operatorGuide is the operator's identity guide, whose Valkey procedures (ending every session, and ending one
// person's sessions while the audit database is down) name the keys this store writes.
func operatorGuide(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "operator", "identity-provider.md"))
	if err != nil {
		t.Fatalf("operator guide: %v", err)
	}
	return string(raw)
}

// TestOperatorGuideNamesEverySessionKey: with control-api's namespace ("session:",
// cmd/control-api/main.go), every key a sign-in writes for a session is named in the guide (ids as <id>, <tenant>,
// <principal>) and is matched by the guide's end-every-session pattern session:session:*, while the login principal
// key, which must survive that delete, is named as session:opaque:principal:<sha256> and is not matched by it.
func TestOperatorGuideNamesEverySessionKey(t *testing.T) {
	guide := operatorGuide(t)
	var mu sync.Mutex
	var written []string
	f := startStoreFake(t, func(args []string) string {
		mu.Lock()
		defer mu.Unlock()
		if len(args) > 1 {
			written = append(written, args[1])
		}
		if strings.EqualFold(args[0], "SET") {
			return "+OK\r\n"
		}
		return ":1\r\n"
	})
	store, err := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"), "session:")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const id, tenant, principal = "SESSION-ID", "TENANT-ID", "PRINCIPAL-ID"
	if err := store.PutSession(ctx, Session{ID: id, TenantID: tenant, PrincipalID: principal, CSRF: "c"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	sessionKeys := append([]string(nil), written...)
	written = written[:0]
	mu.Unlock()
	if len(sessionKeys) < 2 {
		t.Fatalf("a sign-in wrote %q", sessionKeys)
	}
	template := strings.NewReplacer(id, "<id>", tenant, "<tenant>", principal, "<principal>")
	for _, key := range sessionKeys {
		if !strings.HasPrefix(key, "session:session:") {
			t.Fatalf("session key %q is outside the guide's end-every-session pattern session:session:*", key)
		}
		if named := template.Replace(key); !strings.Contains(guide, named) {
			t.Fatalf("operator guide does not name the session key %s", named)
		}
	}
	if !strings.Contains(guide, "session:session:*") {
		t.Fatal("operator guide does not give the end-every-session pattern session:session:*")
	}

	if err := store.PutOpaque(ctx, LoginPrincipalKey("https://idp.example.invalid", "placeholder-subject"), principal, time.Hour); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	opaque := append([]string(nil), written...)
	mu.Unlock()
	if len(opaque) != 1 {
		t.Fatalf("PutOpaque wrote %q", opaque)
	}
	if strings.HasPrefix(opaque[0], "session:session:") {
		t.Fatalf("the login principal key %q would be deleted by the end-every-session pattern", opaque[0])
	}
	named := regexp.MustCompile(`[0-9a-f]{64}$`).ReplaceAllString(opaque[0], "<sha256>")
	if !strings.Contains(guide, named) {
		t.Fatalf("operator guide does not name the login principal key %s", named)
	}
	if !strings.Contains(guide, `printf '%s\0%s'`) {
		t.Fatal("operator guide does not give the login principal digest (issuer, a NUL byte, subject)")
	}
}

// TestEarlierDeactivationsHaveTwoLists: the runbook's section 7 knows only sign-ins that were recorded, so every text that
// sends an operator to it for what earlier deactivations left also names section 8, and says what an empty list means.
func TestEarlierDeactivationsHaveTwoLists(t *testing.T) {
	read := func(path ...string) string {
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "..", "docs"}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	runbook := read("runbooks", "scim-provisioning.md")
	// part is the text from one marker to the next, with its line breaks taken out.
	part := func(text, from, to string) string {
		_, rest, found := strings.Cut(text, from)
		rest, _, ends := strings.Cut(rest, to)
		if !found || !ends {
			t.Errorf("no text from %q to %q", from, to)
		}
		return strings.Join(strings.Fields(rest), " ")
	}
	const anchor = "scim-provisioning.md#8-find-what-people-who-left-still-hold"
	const title = "\n### 8. Find what people who left still hold\n"
	for _, c := range []struct{ where, text, holds string }{
		{"the guide's upgrade steps", part(operatorGuide(t), "\n8. **With SCIM", "\nTo roll back"), "scim-provisioning.md#7-finish-a-deactivation-that-left-sign-ins-to-you"},
		{"the guide's upgrade steps", part(operatorGuide(t), "\n8. **With SCIM", "\nTo roll back"), anchor},
		{"the guide's upgrade steps", part(operatorGuide(t), "\n8. **With SCIM", "\nTo roll back"), "an empty list proves nothing"},
		{"the guide's upgrade steps", part(operatorGuide(t), "\n8. **With SCIM", "\nTo roll back"), "First do [section 6 of the SCIM runbook](../runbooks/scim-provisioning.md#6-after-the-upgrade-find-users-who-kept-access)"},
		{"the guide's upgrade steps", part(operatorGuide(t), "\n8. **With SCIM", "\nTo roll back"), "repeat section 8 after each deactivation"},
		{"the evidence's description", part(read("operator", "worker-governance-workflows.md"), "\n- `version` `\"2\"`", "\n### "), anchor},
		{"what a deactivation does", part(runbook, "\n## Deprovision semantics", "\n### "), "`temporal.enabled` is `true`, `temporal.entitledPacks` contains `agp.identity`, and `temporal.worker.workflows` lists both `agp.identity.DeprovisionCascadeWorkflow` and `agp.identity.DeprovisionSweepWorkflow`"},
		{"what a deactivation does", part(runbook, "\n## Deprovision semantics", "\n### "), "worker-governance-workflows.md#stale-cascades"},
		{"what a deactivation does", part(runbook, "\n## Deprovision semantics", "\n### "), "Before you switch them on, do section 8, step 1, and read its `back` rows"},
		{"what a deactivation does", part(runbook, "\n## Deprovision semantics", "\n### "), "That section 8 lists no `pending` row does not prove it"},
		{"the worker's chart values", part(read("operator", "worker-governance-workflows.md"), "\n### Chart\n", "\n## "), "the Secret `worker-temporal-db` (item `database-url`"},
		{"the worker's chart values", part(read("operator", "worker-governance-workflows.md"), "\n### Chart\n", "\n## "), "`temporal.entitledPacks` must contain `agp.identity`"},
		{"the preconditions", part(runbook, "\n## Preconditions", "\n## "), "The Temporal worker runs the two deprovision workflows, which are off by default (three chart values"},
		{"section 6", part(runbook, "\n### 6. ", "\n### 7. "), "and section 8 for what is held under an id"},
		{"section 7", part(runbook, "\n### 7. ", title), "An empty list does not mean that nothing is left."},
		{"section 7", part(runbook, "\n### 7. ", title), "It also leaves out every sign-in that a deactivation covered, whether or not its cascade has run"},
		{"section 7", part(runbook, "\n### 7. ", title), "it is gone too, but nothing was settled"},
		{"section 8", part(runbook, title, "\n## "), "Active colleagues who have not signed in since the upgrade are listed too"},
		{"section 8", part(runbook, title, "\n## "), "Run this query and section 7's again after a week"},
		{"section 8", part(runbook, title, "\n## "), "if `people` is not about the number of users you expect, the tenant id is wrong"},
		{"section 8", part(runbook, title, "\n## "), "Without dates it shows only the last 24 hours"},
		{"section 8", part(runbook, title, "\n## "), "so everything counted here is still in force"},
		{"section 8", part(runbook, title, "\n## "), "Leave it, unless you know that this person has left"},
		{"section 8", part(runbook, title, "\n## "), "GET session:opaque:principal:<sha256>"},
		{"section 8", part(runbook, title, "\n## "), "an error is no answer. With an external Valkey"},
		{"section 8", part(runbook, title, "\n## "), "/audit/trail?actor_principal_id=<login>&action=identity.login&from="},
		{"section 8", part(runbook, title, "\n## "), "Only if several weeks, the audit trail and these people do not explain the id, treat it as somebody who left."},
		{"section 8", part(runbook, title, "\n## "), "First check that they have not come back under another user: what a present colleague holds stays."},
		{"section 8", part(runbook, title, "\n## "), "/govern/delegations/<id>"},
		{"section 8", part(runbook, title, "\n## "), "What this list cannot show:"},
	} {
		if !strings.Contains(c.text, c.holds) {
			t.Errorf("%s: does not say %q", c.where, c.holds)
		}
	}
}

// TestTextsSayWhoKeepsWhatTheyHold: every text that describes the cascade says what it does with somebody who came back,
// what proves that, and what does not.
func TestTextsSayWhoKeepsWhatTheyHold(t *testing.T) {
	read := func(path ...string) string {
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", ".."}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(raw)), " ")
	}
	runbook, worker := read("docs", "runbooks", "scim-provisioning.md"), read("docs", "operator", "worker-governance-workflows.md")
	notes := read("CHANGELOG.md")
	_, nine, _ := strings.Cut(runbook, " ### 9. Keep what a colleague holds before the workflows run ")
	nine, _, _ = strings.Cut(nine, " ## Verification ")
	for _, c := range []struct{ where, text, holds string }{
		{"the runbook", runbook, "ends what they hold now, unless their return is proven"},
		{"the runbook", runbook, "leaves a login alone when its subject is the `externalId` of an active user and its latest sign-in belonged to that user"},
		{"the runbook", runbook, "**The sign-in belongs to an active user by the `userName` only.** It can be a colleague who got the name"},
		{"the runbook", runbook, "but the last recorded sign-in was not as that user, or there is none.** Sign-ins are recorded since the upgrade only. What the login holds can be from before the person left, or from a return before the upgrade. If they work with you, let them sign in once"},
		{"the runbook", runbook, "**Do not switch them on in the same upgrade:** first let everybody who came back sign in to the new version. Then do section 9"},
		{"the runbook", runbook, "Correct that user's `externalId`, here and in the provider. Section 7 then lists the sign-in as `decide`"},
		{"the runbook", runbook, "if you know that they work with you: section 9, before the workflows run"},
		{"the runbook", runbook, "finish it there. `signs_in_now_as` is then the name of the user you corrected: that is no reason to leave it"},
		{"the runbook's section 7", runbook, "`decide`: do step 2. **A colleague's name in `signs_in_now_as` does not prove that the sign-in is theirs.** Leave it only if that person still works with you, and either your notes say that you kept it for them by section 9, or its `subject` is that person, back at an earlier issuer"},
		{"the runbook's section 9", nine, "**A name in `signs_in_as` does not prove that the person works here:**"},
		{"the runbook's section 9", nine, "Look at the `keeps` rows too: if `signs_in_as` is not the person who uses this sign-in, or that person has left, that user has a wrong `externalId` or should be inactive. Correct it first, here and in the provider; otherwise somebody who left keeps everything. For a person who works with you"},
		{"the runbook's section 9", nine, "At `no sign-in`, or where `signs_in_as` is not their own active user, first let them sign in, and run the query again"},
		{"the runbook's section 9", nine, "**Still `no sign-in`:** they sign in under another id now"},
		{"the runbook's section 9", nine, "**`signs_in_as` is a deactivated user, and `external_id` is the `subject`:** that user has this person's subject"},
		{"the runbook's section 9", nine, "**`signs_in_as` is a deactivated user, and `external_id` is not the `subject`:** both users have the same `userName`, and the person is refused. Give the deactivated one another `userName`, by the `PUT` of section 6, step 5, with their `external_id` as it is and **`\"active\":false`**, and in the provider. Then let the person sign in again"},
		{"the runbook's section 9", nine, "**`signs_in_as` is somebody else, or empty:** two users probably share the name: give one of them another `userName` in the provider, and let the person sign in again"},
		{"the runbook's section 9", nine, "**This list has sign-ins only.** Agents whose sponsor is the deactivated user itself are suspended in any case, also at `keeps`"},
		{"the runbook's section 9", nine, "an admin first gives these agents the person's own active user as sponsor (`PATCH /v1/agents/{id}`). An agent that is suspended already is active again once an admin does the same before its grace period ends (168 hours by default); for such an agent the console offers it too"},
		{"the runbook's section 9", nine, "If, in every tenant, nobody who works with you is left at `ends` or `no sign-in`"},
		{"the runbook's section 9", nine, "section 7 lists it as `decide`: leave it there while the person works with you. So write down its `login`, the person and the date"},
		{"the runbook's section 9", nine, "**While it is paused nobody is deactivated here.**"},
		{"the runbook's section 9", nine, "with the `subject` as `externalId`, `signs_in_as` as `userName`, and `\"active\":true`"},
		{"the runbook's section 9", nine, "with their right `externalId` and **`\"active\":false`**. Correct it in the provider too: otherwise its next sync would end what you kept"},
		{"the runbook's section 9", nine, "correct that user as in step 1, here with **`\"active\":false`** and in the provider"},
		{"the runbook's section 9", nine, "**Do not go on before it says `keeps`.**"},
		{"the runbook's section 9", nine, "Switch the workflows on, and repeat the `DELETE` of one deactivated user in each tenant (section 6, step 3), which starts the tenant's sweep. Wait until the query no longer lists"},
		{"the runbook's section 9", nine, "Leave out anybody who was deactivated meanwhile: `\"active\":true` would let them in again. For them send the same `PUT` with `\"active\":false`"},
		{"the runbook's section 9", nine, "With several people or tenants, do steps 1 to 6 for all of them before step 7, and steps 8 to 10 for all of them after it. If you have to stop before step 7, do steps 8 to 10 at once"},
		{"the runbook's section 9", nine, "**Only after step 8:** otherwise the provider can create a second user"},
		{"the runbook's section 9", nine, "Do section 6, steps 1 to 4, for everybody who was deactivated in the provider meanwhile"},
		{"the runbook's `back`", runbook, "it leaves the id alone only if the other user's `externalId` is the login subject. Otherwise, and always with Microsoft Entra ID, it ends what is counted here: they grant again, and an admin gives their agents a sponsor from the directory (section 9 shows which, and how to keep it)"},
		{"the runbook's step 3", runbook, "what a present colleague holds stays. The worker knows them only by their `externalId`"},
		{"the worker's switch-on", worker, "Where SCIM has deactivated people before, first do [section 9 of the SCIM runbook](../runbooks/scim-provisioning.md#9-keep-what-a-colleague-holds-before-the-workflows-run)"},
		{"the operator document", worker, "A match by user name alone is no proof"},
		{"the operator document", worker, "So let every worker run this release before you switch the workflows on"},
		{"the evidence's description", worker, "`returned_login_principal_ids`. These are covered logins that the cascade did **not** settle"},
		{"the evidence's description", worker, "a `superseded` one has empty steps. A call of such a login that was already running is not listed"},
		{"the stale cascades", worker, "**The worker cannot read `login_principals`:**"},
		{"the release notes", notes, "signed in to this version before the worker got to them keeps what they hold if that is true of the new entry; otherwise the worker ends it"},
		{"the release notes", notes, "follow [section 9 of the runbook](docs/runbooks/scim-provisioning.md#9-keep-what-a-colleague-holds-before-the-workflows-run) before you switch the workflows on"},
	} {
		if !strings.Contains(c.text, c.holds) {
			t.Errorf("%s: does not say %q", c.where, c.holds)
		}
	}
}
