# Change approver: check a two-person change

**Who.** Morgan Ellis is Acme Research's change approver. Sensitive changes (a tool's high-consequence flag,
a production entitlement, a kill recovery, audit administration, a tool's risk class, a break-glass grant)
need two people: a maker proposes, an independent checker decides. Morgan is that checker. The role holds one
action, `change_request.decide`, and makes no changes of its own.

**Goal.** Decide a change someone else proposed, and see it take effect with evidence.

**Before you start.** The demo is running ([how to sign in](README.md#sign-in-as-a-persona)). You need two
people: Olivia Park (operator) to propose the change, and Morgan Ellis to decide it.

## Steps

1. **Set up, as Olivia Park: propose a change.** **Change requests → Propose a change**. Kind:
   `policy_change (Policy change (tool high-consequence flag))`. The form shows the role pair: "Makers:
   admin, operator · Checkers: change-approver. The checker is never the maker." Tool name:
   `repo.post_review_comment`. Tool version: `1`. High consequence: `true` (the value it already has, so the
   demo stays the same). Choose **Propose change**. The answer: the change request is **pending**, and a
   checker decides it next.

2. **Sign in as Morgan Ellis.** On the overview, **Change requests** and **Policy** are open; agents,
   approvals, the audit trail and the kill switch are marked **No access**.

3. **Change requests**, State: **pending**, **Apply filters**. Olivia's request is listed with its maker,
   `tool:repo.post_review_comment@1`, next to the demo story's two pending requests.

   ![Pending change requests as Morgan, with the makers' names](screenshots/change-approver-1.png)

4. **Open** Olivia's request. The panel shows the kind, subject, maker, payload and its digest, and says
   "Your role (change-approver) is a valid checker for this kind."

5. **Approve.** The request becomes **Approved**. Reload after a few seconds: execution reads **Executed**,
   with the time it ran and an **Evidence** reference with its SHA-256. The flag was written to the tool
   version.

   ![The approved change: Approved, Executed, checker Morgan Ellis, with its evidence](screenshots/change-approver-2.png)

Why it matters: no single person can change what makes a tool high consequence, recover a kill or alter audit
settings. Each decision is written as evidence.

## What this persona cannot do

- **Make a change.** On **Change requests → Propose a change**, **Propose change** is disabled for Morgan:
  "Your role (change-approver) checks change requests and never makes them."

  ![Propose change is disabled: the change approver never makes changes](screenshots/change-approver-3.png)

- **Anything outside change requests and policy.** The approval inbox says "Your role (change-approver) cannot
  do this. Reading the approval inbox needs agent.manage."

Leave the demo story's two pending requests (`tool:payments.refund.execute@1` and the `kill_recovery` for the
billing kill) as they are: deciding them changes the story for the other flows.

## What this flow changes in the demo

It adds one approved, executed change request that rewrites `repo.post_review_comment` v1's high-consequence
flag to the value it already had. You can repeat it as often as you like.
