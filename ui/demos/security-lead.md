# Security lead: approve a break-glass grant past its renewal cap

**Who.** Sam Okafor is Acme Research's security lead. The role is deliberately narrow: it holds one action,
`break_glass.approve_beyond_cap`. A break-glass grant is meant as emergency access to an agent, agent version or
tool; an approved grant is recorded, but it does not change what the agent may do yet.
An operator proposes it and a change approver approves it. A grant may be renewed twice; past that cap, only a
security lead may approve it, and that approval starts a new chain.

**Goal.** See the cap stop the usual approver, then approve the grant as the one role allowed to.

**Before you start.** The demo is running ([how to sign in](README.md#sign-in-as-a-persona)). You need three
people: Olivia Park (operator) proposes, Morgan Ellis (change approver) approves, Sam Okafor decides past the
cap. Three browser profiles or windows make this quick.

## Steps

1. **Sign in as Sam Okafor.** On the overview, only **Change requests**, **Edition** and **Status** are open.
   Everything else is marked **No access**: a security lead reads change requests and decides one kind of
   them, nothing more.

   ![The overview as Sam Okafor: only change requests are open](screenshots/security-lead-1.png)

2. **Set up, as Olivia Park: propose a break-glass grant.** **Agent inventory**: copy Code Review Bot's id
   (the **Copy** button under its name). **Change requests → Propose a change**. Kind:
   `break_glass (Break-glass grant)`. The form shows the role pair: "Makers: operator · Checkers:
   change-approver (beyond the renewal cap: security-lead)." Target type: `agent`. Target id: paste the id.
   Reason: for example "Emergency access to the review queue during the incident." Leave the expiry as it is.
   Choose **Propose change** and follow the link in the answer to the request.

3. **As Morgan Ellis: approve it.** Open the request (Morgan's **Change requests** list, or the link). The panel
   says "Your role (change-approver) is a valid checker until the break-glass renewal cap is reached; past it
   only a security lead may approve (break_glass_renewal_cap)." Choose **Approve**. The request is **Approved**.

4. **Repeat steps 2 and 3** for the same agent until Morgan's **Approve** is refused. On a fresh demo that is the
   fourth request (the first grant and two renewals are approved). If a security lead has already reset the
   chain in this demo, it is the third. The refusal reads:
   "Approve refused (412): The break-glass renewal cap is reached: this needs a security-lead approved change
   request (break_glass_renewal_cap)." The request stays pending.

   ![Morgan's approval refused at the renewal cap](screenshots/security-lead-2.png)

5. **As Sam Okafor: open that pending request.** The panel says "Your role (security-lead) checks this kind
   only beyond the break-glass renewal cap." Choose **Approve**. The request is **Approved**, checker
   **Sam Okafor as security-lead**, with **Chain reset**: the next grant for this agent starts a new chain.

   ![Sam's approval: Approved, checker Sam Okafor as security-lead, Chain reset](screenshots/security-lead-3.png)

Why it matters: emergency access cannot be renewed forever by the usual approver. Past the cap, a person with
security authority has to look at it.

## What this persona cannot do

- **Decide any other change.** **Change requests**, State **pending**, Kind **policy_change**, **Open** the
  pending request. The panel says "Your role (security-lead) is not a checker for this kind". Choose
  **Approve**: the server refuses it with "Approve refused (403): Your role is not allowed on this side of the
  maker-checker pair for this kind (conflicting_roles)." Nothing changes.
- **Propose a change.** **Propose change** is disabled: "Your role (security-lead) checks change requests and
  never makes them."
- **Anything else.** The approval inbox says "Your role (security-lead) cannot do this. Reading the approval
  inbox needs agent.manage." The kill switch says "Your role (security-lead) cannot do this. It needs
  kill.engage."

## What this flow changes in the demo

It adds break-glass change requests for Code Review Bot, all approved, each with its evidence record. The
other flows do not depend on them. You can repeat the flow as often as you like.
