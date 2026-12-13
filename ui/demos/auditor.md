# Auditor: read the record, export a signed report and verify it

**Who.** Jordan Vale is Acme Research's auditor, a read-only viewer. The role holds `audit.read` and
`directory.read`: it reads what agents did and what people decided, and changes nothing.

**Goal.** Follow an agent's run, see every gateway decision with its reason, read the tamper-evident audit
log, and take away a signed compliance report that anyone can verify.

**Before you start.** The demo is running; sign in as **Jordan Vale** ([how](README.md#sign-in-as-a-persona)).
On the overview, **Agent runs**, **Change requests**, **Policy**, **Policy decisions**, **Policy advisor**,
**Audit trail**, **Edition** and **Status** are open; the rest is marked **No access**. Run another flow first
(for example the [agent owner's](agent-owner.md)) if you want fresh runs to look at.

## Steps

1. **Agent runs.** Every run in the tenant, newest first, with its agent, purpose, state and duration. The
   **Run the demo agent** panel says "Your role (auditor) cannot do this.": an auditor reads runs but never
   starts one.

   ![Agent runs as the auditor: every run listed, the demo agent panel refused](screenshots/auditor-1.png)

2. **View timeline** on any run. The run's tool calls (allowed or denied, with the reason and the signed policy
   version), model calls with their cost, approvals and kills, in order.

3. **Policy decisions.** Every decision the Tool Gateway made in the time range, grouped into **Patterns** by
   capability and reason: for example `crm.export / policy_risk_high` "Denied by policy: risk is high",
   `billing.lookup / hitl_required` "Held for human approval", and `kb.search / kill_switch` "Stopped by the
   kill switch" once an operator has run the kill flow. Select a group to filter to it.

   ![Policy decisions grouped by capability and reason](screenshots/auditor-2.png)

4. **Audit trail → Recent audit events.** The tenant's audit log, newest first: each governed action with its
   outcome, actor and event hash, its place in the hash chain. Reads of the record are in it too, as
   `audit.read` rows: reading the record is itself recorded.

   ![The tenant audit log with outcomes and event hashes](screenshots/auditor-3.png)

5. **Export a compliance report.** On the same page, leave the window and the format (JSON, with manifest
   digest) as they are and choose **Export compliance report**. The browser saves `compliance-report.json`,
   and the page says "Exported compliance-report.json. The export is recorded in the audit log."

6. **Verify it.** Under **Verify a report**, choose the file you just saved. The page checks it against the
   workspace's signing keys and answers **Valid**, with the key id that signed it.

   ![The exported report verified: Valid, with the signing key id](screenshots/auditor-4.png)

Why it matters: the evidence is complete, tamper-evident and portable. An auditor can hand the report to
someone outside the platform, and it can be checked.

## What this persona cannot do

- **Start or stop an agent.** Step 1: the demo agent panel refuses the auditor. **Kill switch** is marked
  **No access**.
- **Decide anything.** The approval inbox says "Your role (auditor) cannot do this. Reading the approval inbox
  needs agent.manage."

## What this flow changes in the demo

Nothing but the audit log: each read and the export are recorded there. You can repeat it as often as you like.
