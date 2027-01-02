# Release notes: beta

What is new since 0.1.0-beta.10, in short. The [changelog](../../CHANGELOG.md) has every change, and every earlier release.
The [beta guide](BETA.md) says how to run the beta and what it does not do yet.

**If you run an earlier beta, read "Before you upgrade" at the top of the [changelog](../../CHANGELOG.md) first.** The order
of the steps matters, and without the database migration nobody can sign in.

## What is new

- **A web console.** Set up an installation, manage agents and tools, decide approvals and change requests, use the kill
  switch, write policies, and read the audit trail in the browser. The console itself is new in the Helm chart, and on by
  default; the agent governance it manages is not (see below). On the local stack it opens at http://localhost:3001; the
  [beta guide](BETA.md#step-3-sign-in-to-the-console) says how to sign in.
- **Sign-in through your identity provider, set up at install.** You name your OpenID Connect provider and the group of the
  first admins, and the chart checks the provider before it installs. Admins then map groups to roles in the console. See
  [Identity provider and licence](../operator/identity-provider.md).
- **A deactivation takes effect or reports an error.** When your identity provider deactivates somebody through SCIM, every
  session that is provably theirs ends. What they granted, requested or sponsor ends only with two workflows that are off
  by default. See the [SCIM runbook](../runbooks/scim-provisioning.md).
- **Sponsors do not approve for their own agents.** Somebody who sponsors an agent can no longer approve its
  high-consequence calls.

## Before you rely on it

- The new parts have been tried on the local stack only, not on a deployed installation.
- No container images are published: for a Helm installation you
  [build them yourself](../operator/identity-provider.md#build-the-images).
- Agent governance is off in the Helm chart: the Tool Gateway, the kill switch and every feature pack, and with them most
  areas of the console, until you [turn them on](../operator/tool-gateway.md#turn-agent-governance-on).
- On a Helm installation, a call held for approval cannot be completed yet.
- There is no production licence yet, so the enterprise edition runs on the local stack only.

The [beta guide](BETA.md#known-limits) has the full list.
