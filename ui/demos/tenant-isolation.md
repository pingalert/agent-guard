# Tenant isolation: a second tenant sees nothing of the first

**Who.** Noah Lindqvist is an operator in Northwind Labs, a second tenant on the same installation. Northwind
was onboarded recently and has no agents yet. His role is the same as Olivia Park's in Acme Research.

**Goal.** Show that the same role in another tenant reaches none of Acme Research's agents, runs, approvals or
pages, even with a direct link.

**Before you start.** The demo is running. The sign-in page has a separate **Northwind Labs** section with
Noah's button ([how to sign in](README.md#sign-in-as-a-persona)). For step 4 you need the link of one Acme run:
sign in as Avery Stone, open **Agent runs**, and copy the **View timeline** link of any run.

## Steps

1. **Sign in as Noah Lindqvist → Agent inventory.** "No agents yet". Acme Research's three agents are not
   listed, though Noah's operator role may manage agents.

   ![Agent inventory as Noah Lindqvist: No agents yet](screenshots/tenant-isolation-1.png)

2. **Agent runs.** "No runs found". The **Run the demo agent** panel says "The demo agent acts in another tenant
   than the one you are signed in to.": the demo agent belongs to Acme Research, so Noah cannot start it.

   ![Agent runs as Noah: no runs, and the demo agent refused for another tenant](screenshots/tenant-isolation-2.png)

3. **Approval inbox.** "Nothing to review", while Acme Research has held calls waiting.

4. **Open the Acme run link** you copied (`http://localhost:3000/agents/runs/<run id>`) in Noah's window. The
   page says "This page could not be found." Northwind's session cannot read Acme's run, even by its id.

   ![An Acme run link opened as Noah: This page could not be found](screenshots/tenant-isolation-3.png)

Why it matters: each tenant's data is separate at the API, not just hidden in the UI. The tenant comes from the
signed-in session, and a link from another tenant leads nowhere.

## What this persona cannot do

Everything in this flow is a refusal: Noah sees no Acme agent, run or approval, cannot start Acme's demo agent,
and cannot open an Acme run by its link. Within Northwind, his operator role works as Olivia's does in Acme; it
only has nothing to work on yet.

## What this flow changes in the demo

Nothing. You can repeat it as often as you like.
