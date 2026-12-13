# Agent owner: run your agent, read a denial, deny a held call

**Who.** Taylor Reed owns (sponsors) Acme Research's agents, Code Review Bot and Support Copilot. An agent
owner manages their own agents: registers versions and tools, runs them, and reads what the gateway
decided about each call.

**Goal.** Run Support Copilot, see a call the policy denies and why, and stop a held call on your own agent.
Then see where the owner's power ends: you can deny your agent's held call but not approve it.

**Before you start.** The demo is running; sign in as **Taylor Reed** ([how](README.md#sign-in-as-a-persona)).
On the overview, **Audit trail**, **Kill switch** and **Hybrid runtimes** are marked **No access**.

## Steps

1. **Agent runs → Run the demo agent → Denied call.** The agent searches the knowledge base (`kb.search`),
   then tries to export CRM contacts (`crm.export`). Wait a moment and open the run's timeline from the
   panel's link.

2. **Read the timeline.** The run **Succeeded**, with two tool calls: `kb.search` **allowed** (risk 39,
   "Allowed by policy") and `crm.export` **denied**: "Denied by policy: risk is high". The agent carried on
   and finished with a model call. Each decision names the signed policy version that made it.

   ![The run timeline: kb.search allowed, crm.export denied by policy](screenshots/agent-owner-1.png)

3. **Agent runs → Held for approval.** The agent asks for `billing.lookup`, which the gateway holds for a
   person. The panel says the run waits for an approval.

4. **Approval inbox.** The held `billing.lookup in local` call is listed with its arguments and risk score.
   **Approve** is marked **No access**: "Your role (agent-owner) cannot do this. It needs approval.decide."
   **Deny** is available, because this is your own agent.

   ![The held call as the agent owner: Approve needs approval.decide, Deny is open](screenshots/agent-owner-2.png)

5. **Deny it.** Type a reason (optional; it is recorded with the decision in the audit trail), then choose
   **Deny**. The card reads **Decided: Denied**.

6. **Open the run's timeline again.** The run ended **Cancelled**: the call was held, **Approval
   requested**, **Approval decided** as denied, **Run ended**. Nothing ran.

Why it matters: owners can always stop their own agent's risky call, but letting one through needs someone
with the authority to approve it.

## What this persona cannot do

- **Approve a held call.** Step 4: Approve needs `approval.decide` (admin or operator).
- **Use the kill switch.** **Kill switch**: the console shows "Your role (agent-owner) cannot do this. It
  needs kill.engage." beside **Engage kill** and **Look up**. The owner can start the demo agent's killed
  loop but cannot stop it; an operator does that ([operator flow](operator.md)).

  ![The kill console as the agent owner: Engage kill needs kill.engage](screenshots/agent-owner-3.png)

- **Read the tenant audit log.** **Audit trail** is marked **No access**.

## What this flow changes in the demo

It adds two demo agent runs and one denied approval. You can repeat it as often as you like.
