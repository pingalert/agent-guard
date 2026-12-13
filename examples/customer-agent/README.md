# Customer agent example

Your agent's tool calls through the tool gateway, with the Python SDK.

`agent.py` is a small agent that makes governed tool calls the way your own agent would: it builds the
request with the SDK (`sdks/python/src`, loaded from source), sends it to the gateway with the agent's own
token, and prints what the gateway answered, one plain line per call. It needs Python 3 and nothing else.

## What you need

1. **The gateway address.** The base URL of your deployment's tool gateway. Pass `--gateway URL` or set
   `AGENT_GATEWAY_URL`.
2. **The agent's token.** A registered agent calls with its own token, not a person's. How an agent gets its
   identity and how the gateway trusts it is in [the tool gateway guide](../../docs/operator/tool-gateway.md)
   and [trusted issuers](../../docs/operator/trusted-issuers.md); ask your platform operator to register the
   agent and issue a token for the tool gateway audience. Put the token alone in a file, `chmod 600` it, and pass
   `--token-file PATH` or set `AGENT_TOKEN_FILE`. The file must be a regular file (not a symlink) of mode 0600
   or stricter, holding one token. The agent never prints the token.
3. **The agent's identity.** A small JSON file, `--config PATH` or `AGENT_CONFIG`:

```json
{
  "tenant_id": "<tenant uuid>",
  "agent_id": "<agent uuid>",
  "agent_version_id": "<agent version uuid>",
  "agent_run_id": "<optional: the run uuid, when you do not pass --run or AGENT_RUN_ID>",
  "pack_id": "agp.tools",
  "purpose": "customer support",
  "environment": "local",
  "policy": {"bundle_id": "<policy bundle>", "version": "<version>", "digest": "sha256:<hex>"},
  "delegation_chain": [{"id": "<user uuid>", "type": "PRINCIPAL_TYPE_V1_USER"}]
}
```

The ids are UUIDs your operator gives you. `delegation_chain` is the person the agent acts for.

## Start a run

An agent calls tools inside a run, and the gateway refuses a call whose run was never started for this agent. A
person or an application starts the run: in the UI, Agents, Inventory, Execute, which shows `Run started: <id>`;
or through the API, `POST /v1/agents/{agent_id}/runs`. Then give the agent that id with `--run RUN_ID`, or
`AGENT_RUN_ID`, or `agent_run_id` in the config file (in that order of precedence). Without one the agent stops
with exit status 2.

## Commands

```
python3 agent.py [--gateway URL] [--token-file PATH] [--config PATH] [--run RUN_ID] <command>
```

**Call a tool** once, or N times:

```
python3 agent.py call <capability> [--times N] [--args JSON]
python3 agent.py call kb.search
python3 agent.py call kb.search --times 11
```

**Call until the gateway refuses**, then print the refusal and stop (exit 0). `--every` is the pause between calls
in seconds, `--max` the most calls to make:

```
python3 agent.py until-refused <capability> [--every SECONDS] [--max N]
```

**Send the agent's history with a call.** The text of a tool output the agent has read goes with the call as one
segment, with an intent naming the same tool, so the gateway can check it for injected instructions:

```
python3 agent.py call <capability> --tool-output-file FILE --intent-args JSON
python3 agent.py call kb.search --tool-output-file page.txt --intent-args '{"query": "how do I reset my password"}'
```

## What it prints

```
allowed  kb.search  request <id>
held for approval  billing.refund  request <id>
refused  <reason_code>  <message>
killed  <reason_code>
steered  use <tool>  <reason>
rate limited  retry after <n> s  <message>
```

Exit status: 0 when every call got an answer from the gateway (allowed, held, steered, rate limited and refused
are all answers); 1 when the token is not accepted or the gateway cannot answer; 2 for a usage or setup error
(no token, a bad token file, no config).

## Tests

```
python3 -B -m unittest discover -s examples/customer-agent/tests -t examples/customer-agent
```
