# Operator: stop a runaway agent with the kill switch, then recover

**Who.** Olivia Park runs operations for Acme Research. Operators manage agents, delegations and tools,
decide held calls, propose two-person changes, and own the kill switch.

**Goal.** An agent is looping. Stop it in seconds with a scoped kill, watch the run end, then bring the agent
back with an explicit, confirmed recovery.

**Before you start.** The demo is running; sign in as **Olivia Park** ([how](README.md#sign-in-as-a-persona)).
Have the **Kill switch** page ready in a second tab: you have 40 seconds after step 1.

## Steps

1. **Agent runs → Run the demo agent → Killed loop.** Support Copilot calls `kb.search` every 4 seconds, up to
   15 times. The panel tells you what to do next and shows the agent's id with a **Copy** button. Copy it.

2. **Kill switch → Engage a kill.** Scope: `agent`. Scope ID: paste the agent's id. Reason: for example
   "Support Copilot is looping on kb.search; stop it while we look." Choose **Engage kill**. The kill is
   listed first, **Engaged — denying calls**, with its scope, id and reason.

   ![The new kill: Engaged, denying calls, with its scope and reason](screenshots/operator-1.png)

3. **Agent runs → View timeline** for the run. Within a few seconds it reads **Cancelled**. The timeline
   shows **Kill switch engaged**, then the next `kb.search` **denied**: "Stopped by the kill switch". A
   call may still pass in the few seconds the kill takes to reach the gateway.

   ![The run timeline: kill engaged, the next call stopped by the kill switch, run cancelled](screenshots/operator-2.png)

4. **Kill switch → Acknowledge kill** on your kill. Recovery never happens in one click: the card now asks
   you to type the scope id to confirm.

5. **Re-enable.** Type the agent's id into "Type the scope id … to confirm re-enable", add post-incident
   evidence if you like ("Loop stopped; nothing else was affected."), and choose **Re-enable this scope**.
   The card reads **Recovered**: "This scope has been safely re-enabled." The agent can run again.

   ![The recovered kill: This scope has been safely re-enabled](screenshots/operator-3.png)

Why it matters: one person can stop an agent at once, every kill carries a reason, and bringing the agent back
is a deliberate, recorded step.

Also on this page: the demo story's `billing.agent` kill stays **Engaged**, and **Change requests** holds a
pending `kill_recovery` request for it, waiting for a change approver. Leave both as they are, so the story
stays the same for the next person.

## What this persona cannot do

- **Read the tenant audit log.** **Audit trail** is marked **No access** in the navigation. The page opens,
  but under **Recent audit events** it says "The tenant audit log is read by the auditor and admin roles
  (audit.read)." Operators act; auditors and admins read the record.

  ![The audit trail as an operator: the tenant audit log needs audit.read](screenshots/operator-4.png)

- **Register a hybrid runtime.** **Hybrid runtimes** is marked **No access** (it needs `entitlement.manage`,
  an admin action).

## What this flow changes in the demo

It adds one cancelled demo agent run and one kill on Support Copilot that ends **Recovered**. Always finish
step 5: until the kill is re-enabled, every call of the demo agent is refused and the other flows' runs fail.
