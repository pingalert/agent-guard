# Demo web UI

> **This UI is for demos.** It shows the governance features of PingAlert Agent Guard on the local demo stack:
> agents and their runs, held calls and approvals, two-person changes, the kill switch, policy decisions and the
> audit log, each as one of the seeded people sees it. It is not a supported production interface. The product
> surface is the control API and the SDKs; this UI calls the same API with the signed-in person's session, and
> the server checks every action.

## Run it

The demo stack serves this UI at http://localhost:3000, signed in through a local mock identity provider:

```bash
deploy/local/demo/up.sh            # from the repository root
deploy/local/demo/up.sh --status   # the URLs and the people you can sign in as
```

[Demo flows](demos/README.md) has what you need before the first start, how to sign in as each person, and the
limits of the demo. [Local demo](../docs/operator/local-demo.md) describes every service of the stack.

## Demo flows, one per persona

| Persona | Flow |
|---|---|
| Platform admin (Avery Stone, Priya Nair) | [Run the agent, approve a held call, change a risk value with a second admin](demos/platform-admin.md) |
| Agent owner (Taylor Reed) | [Run your agent, read a denial, deny a held call](demos/agent-owner.md) |
| Operator (Olivia Park) | [Stop a runaway agent with the kill switch, then recover](demos/operator.md) |
| Change approver (Morgan Ellis) | [Check a two-person change](demos/change-approver.md) |
| Security lead (Sam Okafor) | [Approve a break-glass grant past its renewal cap](demos/security-lead.md) |
| Auditor (Jordan Vale) | [Read the record, export a signed report and verify it](demos/auditor.md) |
| Tenant isolation (Noah Lindqvist) | [A second tenant sees nothing of the first](demos/tenant-isolation.md) |

## Layout

| Path | What it is |
|---|---|
| `app/` | The pages (Next.js app router) |
| `components/` | Page parts: tables, forms, the navigation |
| `lib/` | API clients, navigation and the role gating of controls |
| `demos/` | The persona flows and their screenshots |
| `e2e/` | Playwright tests; `*.live.spec.ts` run against the demo stack with `PLAYWRIGHT_LIVE=1` |
| `tests/` | Vitest unit tests |
