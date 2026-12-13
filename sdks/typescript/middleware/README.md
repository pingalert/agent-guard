# @pingalert/agent-guard

Governed tool calls for agent frameworks. `Guard` makes one tool call through the [`@pingalert/agent-guard-attach`](https://github.com/pingalert/agent-guard/tree/main/sdks/typescript) client and answers it as a verdict: allow, deny, steer or approval. `agentGuardMiddleware` turns that verdict into the tool-error path of LangChain.js (`langchain` 1.x).

It needs Node.js 20 or later. This is a beta release.

## Install

    npm install @pingalert/agent-guard@beta

This installs `@pingalert/agent-guard-attach` with it. To use the client alone, install `@pingalert/agent-guard-attach@beta` instead.

## Use

```ts
import { AgentGuardClient } from "@pingalert/agent-guard-attach";
import { Guard } from "@pingalert/agent-guard";

// `ctx` is the attach context issued for your agent; see the attach package.
const client = new AgentGuardClient({ toolBaseUrl, modelBaseUrl, ctx });
const verdict = await new Guard(client).call("kb.search", { q: "x" });
// verdict.kind is "allow", "deny", "steer" or "approval"
```

| Gateway answer | Verdict | What the framework sees |
|---|---|---|
| 200 | allow | the gateway's output as the tool result |
| 403 | deny | a tool error with the reason |
| 412 steer | steer | a tool error naming the alternative; with `followSteer` the alternative is called once and its result returned |
| 412 hold | approval | the approval is filed; not approved in time, a tool error names the approval |

For LangChain.js, pass the middleware to `createMiddleware`:

```ts
import { createMiddleware } from "langchain";
import { Guard, agentGuardMiddleware } from "@pingalert/agent-guard";

const guard = new Guard(client);
const middleware = createMiddleware(agentGuardMiddleware(guard));
```

`langchain` and `@langchain/core` are not dependencies of this package; install them yourself.

## Source and licence

Source and issues: <https://github.com/pingalert/agent-guard>. Licensed under Apache-2.0.
