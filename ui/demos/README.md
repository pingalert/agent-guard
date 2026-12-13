# Demo flows, one per persona

> **The web UI is a demo UI.** It shows what PingAlert Agent Guard governs, and who may do what, on a local
> demo stack. It is not a supported production interface. The product surface is the control API and the
> SDKs; the UI calls the same API with the signed-in person's session.

Each flow below is a short walk through the demo UI as one seeded person. It says who the person is, what
they do, what they see, and what the product refuses them. The refusals are part of the story: every role
sees only what its permissions allow, and the server checks each action again, whatever the UI shows.

## Start the demo

Do the "Before you start" and "Step 1" parts of the [beta guide](../../docs/beta/BETA.md) once (Docker with
Compose, Python 3, the pinned Go toolchain, and the MinIO image built from source). Then, from the repository
root:

```bash
deploy/local/demo/up.sh            # starts the stack and seeds the demo story the first time
deploy/local/demo/up.sh --status   # the URLs, the seeded people and their roles
deploy/local/demo/up.sh --down     # stops the stack and keeps its data
```

The first start builds the images and takes a while. [Local demo](../../docs/operator/local-demo.md) explains
every service, the demo agent, and how an approval resumes a held call.

## Sign in as a persona

1. Open http://localhost:3000 and choose **Sign in**.
2. The sign-in page of the local identity provider lists one button per seeded person. Choose one.
3. You land on the overview. Workspaces your role cannot use are marked **No access**, in the navigation
   and on the overview.

To switch persona, sign out (bottom of the navigation) and sign in again, or use a second browser profile
or a private window so that two people are signed in at once. Several flows need two people.

| Person | Role | Tenant |
|---|---|---|
| Avery Stone | admin | Acme Research |
| Priya Nair | admin (second approver) | Acme Research |
| Olivia Park | operator | Acme Research |
| Sam Okafor | security-lead | Acme Research |
| Jordan Vale | auditor | Acme Research |
| Morgan Ellis | change-approver | Acme Research |
| Taylor Reed | agent-owner | Acme Research |
| Noah Lindqvist | operator | Northwind Labs |

## The flows

| Persona | Flow | In one line |
|---|---|---|
| Platform admin (Avery, Priya) | [platform-admin.md](platform-admin.md) | Run the demo agent, approve its held call, and change a risk value with a second admin. |
| Agent owner (Taylor) | [agent-owner.md](agent-owner.md) | Run your agent, read why a call was denied, and deny a held call on your own agent. |
| Operator (Olivia) | [operator.md](operator.md) | Stop a runaway agent with the kill switch, then recover it. |
| Change approver (Morgan) | [change-approver.md](change-approver.md) | Check and approve a two-person change that someone else proposed. |
| Security lead (Sam) | [security-lead.md](security-lead.md) | Approve a break-glass grant that has gone past its renewal cap. |
| Auditor (Jordan) | [auditor.md](auditor.md) | Read runs, policy decisions and the audit log; export a signed report and verify it. |
| Tenant isolation (Noah) | [tenant-isolation.md](tenant-isolation.md) | Sign in to a second tenant and see none of the first one's data. |

The flows can run in any order and as often as you like. Each one says what it changes in the demo data.

## The demo agent

Several flows start the demo agent, Support Copilot, from the **Run the demo agent** panel on the
**Agent runs** page. It plays one of four scripted scenarios: an allowed call, a denied call, a call held
for approval, and a loop that you stop with the kill switch. Its tool calls go through the Tool Gateway,
so every decision is real and lands on the run's timeline. The agent runs one scenario at a time; the
panel says when it is busy. Only an admin, operator or agent-owner of Acme Research may start it.

## Limits of the demo

- **Local only.** The stack runs on one machine. Sign-in goes through a mock identity provider with fixed
  people, and the data is a seeded demo story with no real customers or secrets.
- **Demo data changes.** The flows add runs, approvals, kills and change requests. They restate values that
  are already in force, so the story stays usable. `deploy/local/demo/up.sh --status` shows the current
  state.
- **Not production.** Keys, licences and the model gateway are local stand-ins. See "Limits of this demo"
  in [Local demo](../../docs/operator/local-demo.md).

## Keeping the flows true

`ui/e2e/persona-flows.live.spec.ts` walks every flow against a running demo, checks what each step shows,
and writes the screenshots in [screenshots/](screenshots/). With the demo up:

```bash
cd ui   # after `pnpm install` in ui/
PLAYWRIGHT_LIVE=1 pnpm exec playwright test -c playwright.live.config.ts e2e/persona-flows.live.spec.ts
```
