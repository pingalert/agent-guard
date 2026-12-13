# Platform admin: run an agent, approve a held call, change a risk value with a second admin

**Who.** Avery Stone and Priya Nair are the platform admins of Acme Research. Admins see every workspace.
They register agents, decide held tool calls and set the numbers that feed every risk score.

**Goal.** Watch a real agent run get held for a human, approve it, and see the run resume. Then change an
agent's trust score, which takes two people: Avery proposes, Priya approves.

**Before you start.** The demo is running and you can sign in ([how](README.md#sign-in-as-a-persona)).
Part 2 needs two people signed in at once: use a second browser profile or a private window for Priya.

## Part 1: approve a held tool call

1. **Sign in as Avery Stone.** The overview lists every workspace under Agents, Governance and Operations.
   None is marked **No access**.

   ![The overview as Avery Stone: every workspace is open](screenshots/platform-admin-1.png)

2. **Agent inventory.** Three agents: Code Review Bot, Support Copilot, and the Shared-Inbox Summarizer
   that discovery found in Slack. The discovered one shows "Discovered, not registered. Observe only.": the
   platform watches it but cannot run it until someone registers it.

3. **Agent runs → Run the demo agent → Held for approval.** The panel says the run started and links its
   timeline. The agent asks for `billing.lookup`; the Tool Gateway scores the call (79 out of 100) and holds
   it for a person. The run stays **Running** while it waits.

4. **Approval inbox.** The held call is at the top: `billing.lookup in local`. The card shows the exact
   call (tool version, resource, arguments and their digest) and the risk breakdown, factor by factor.
   Choose **Approve**. The card reads **Decided: Approved**. Approving lets exactly this call run once.

   ![The held billing.lookup call with its risk breakdown, decided Approved](screenshots/platform-admin-2.png)

5. **Agent runs → View timeline** (or the link in the panel). After a few seconds the run reads
   **Succeeded**. The timeline shows the whole story in order: the call held for approval, **Approval
   requested**, **Approval decided**, the call allowed and executed, **Resumed after approval**, the model
   call, and **Run ended**.

   ![The run timeline: held, approved, resumed, ended](screenshots/platform-admin-3.png)

Why it matters: a risky call never runs on the agent's say-so. A person decides, the decision is bound to
that exact call, and the run's timeline is the evidence.

## Part 2: a two-person risk change

6. **Risk context.** Under **Agent trust score**, choose Code Review Bot and **Look up**. You see the
   current score, its revision, and who proposed and approved it.

7. **Propose a value.** Kind: Agent trust score. Agent: Code Review Bot. Trust score: type the current score
   (the demo keeps it unchanged). Base revision is filled from the lookup. Choose **Propose**. The answer says
   the proposal is pending and is listed under **Decide proposals**.

8. **Reload the page.** Your proposal is in the **Decide proposals** table, and its **Approve** button is
   disabled for you: "You proposed this one. Another person approves it."

   ![Avery's own proposal: Approve is disabled for the proposer](screenshots/platform-admin-4.png)

9. **Sign in as Priya Nair** in the second window. **Risk context → Decide proposals**: choose **Approve**
   on Avery's proposal. The answer says the proposal is now approved. Look up Code Review Bot again: the
   revision went up by one, proposed by Avery Stone, approved by Priya Nair.

Why it matters: the numbers that decide whether a call needs a human cannot be changed by one person.

## What this persona cannot do

- **Decide a change request.** As Avery, open **Change requests**, filter **pending** and **policy_change**,
  and **Open** the request. The panel says "Your role (admin) is not a checker for this kind". Choose
  **Approve** anyway: the server refuses it with
  "Approve refused (403): Your role is not allowed on this side of the maker-checker pair for this kind
  (conflicting_roles)." Admins propose such changes; a change approver decides them.
- **Approve your own proposal.** Step 8 above.

## What this flow changes in the demo

It adds one demo agent run and one approved approval, and one approved trust-score proposal that keeps
Code Review Bot's score as it was. You can repeat it as often as you like.
