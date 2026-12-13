# @pingalert/agent-guard-attach

The PingAlert Agent Guard attach client for TypeScript. It wraps the Tool Gateway and Model Gateway base URLs, sends an action envelope with every tool call, and fails closed before any network call if a required telemetry attribute is missing.

It has no runtime dependencies and needs Node.js 20 or later. This is a beta release.

For before-tool middleware on top of this client, see [`@pingalert/agent-guard`](https://github.com/pingalert/agent-guard/tree/main/sdks/typescript/middleware).

## Install

    npm install @pingalert/agent-guard-attach@beta

## Use

```ts
import { AgentGuardClient, type AttachContext } from "@pingalert/agent-guard-attach";

const ctx: AttachContext = {
  tenantId: "01999999-0000-7000-8000-000000000001",
  principal: { id: "01999999-0000-7000-8000-0000000000aa", type: "PRINCIPAL_TYPE_V1_AGENT" },
  agentId: "01999999-0000-7000-8000-0000000000b1",
  agentVersionId: "01999999-0000-7000-8000-0000000000b2",
  agentRunId: "01999999-0000-7000-8000-0000000000b3",
  packId: "agp-tools",
  purpose: "support.triage",
  environment: "staging",
  policy: { bundleId: "platform-authz", version: "platform-authz-v1", digest: "sha256:..." },
  classification: [],
  labels: {},
};

const client = new AgentGuardClient({
  toolBaseUrl: "http://127.0.0.1:18080",
  modelBaseUrl: "http://127.0.0.1:18080",
  ctx,
});

const resource = { type: "dataset", id: "01999999-0000-7000-8000-0000000000d1" };
const answer = await client.tool.invoke("kb.search", 1, { q: "x" }, { resource });
```

The identifiers above are placeholders; use the ones issued for your agent. A refused call throws a typed error such as `PermissionDenied`, `Steered` or `ApprovalRequired`.

## Source and licence

Source and issues: <https://github.com/pingalert/agent-guard>. Licensed under Apache-2.0.
