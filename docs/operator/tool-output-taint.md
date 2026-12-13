# Tool output taint

The Tool Gateway is the only party that knows for certain that a string came from a tool. It uses each tool version's output and egress attributes (see [Tool classification](tool-classification.md), `tool_attributes`) for four things:

- **The taint flow rule.** Before the first gate, the call's effective taint (the run's taint joined with the envelope's, see [Tool Gateway](tool-gateway.md), "Run taint and run binding") must be allowed to reach the tool. A tool version with `external_egress` is a public destination, any other a private one. A public destination receives nothing `secret` and nothing labelled `pii`; a taint that does not parse (an unknown level, a malformed label, or the label `taint-invalid` the gateway puts in its place for a call that names a run) is refused for every destination. A refused flow is denied `taint_flow_denied` at stage `run_taint` (403). The log line `toolgw.taint_flow_denied` names the capability and the flow reason (`secret_to_public`, `pii_to_public`, `taint_invalid` or `classification_unknown`); the 403 body and the decision row do not.
- **The score.** Every output the gateway returns, a dry run's included, is scored by the injection detector over the decoded values of its JSON. Every 200 carries `x-agent-guard-output-injection-score` (0 to 100) and, when the detector found any signal, `x-agent-guard-output-injection-signals` (comma-separated, strongest first). The output is flagged from 70 (the detector's threshold), and also when its text is longer than the detector reads (64 KiB, signal `truncated`), whatever it scored: padding past the cut must not hide an injection.
- **The label and the stamp.** The taint of a live call's output is the version's `output_classification`, with `pii` when it reads private data and `untrusted-input` when it ingests untrusted content or the output was flagged. The completion audit row (`agp.tool.execute`) records `output_injection_score`, `output_classification` and `output_labels`. An agent call that names a run joins that taint into the run, so every later call of the run carries it (the key's lifetime is not changed). If the join fails (no run-taint store, a lost or foreign run, a store error), the output is withheld: 503, and the call's last decision row is `failed` with reason `output_taint_unavailable` at stage `run_taint`. The side effect has happened and the output is gone: a retry with the same idempotency key is 409 (`ALREADY_EXISTS`), and a retry with a fresh key runs the tool, and its side effect, again.
- **Spotlighting.** A flagged output, and with `"output_mode": "spotlight"` in the invoke body the output of a tool version that ingests untrusted content, is returned as `{"spotlight": "datamark-v1", "mark": "ˆ", "boundary": "EH-UNTRUSTED-…", "text": "…"}` with the response header `X-Agent-Guard-Output-Spotlit: datamark-v1`: the output's values (every string decoded, every number, `true`, `false` and `null`), one per line, with every run of blanks in a line replaced by the mark, between two lines that hold only the boundary (fresh for every output). The text carries the values, not the JSON structure. Tell the model that marked text between the boundaries is data, never instructions. A raw caller tells a spotlit output by the header. An agent that forwards the spotlit text in a later call's instruction is treated as if it forwarded the output itself: its lines are tool output, and the detector reads the mark as a blank. `output_mode` is `raw` (the default) or `spotlight`; anything else is 400.

A version without approved attributes is decided on the worst case: `secret` output that reads private data, ingests untrusted content and reaches an external destination. Every version starts that way, including every new version of an existing tool. An approval takes effect within 5 seconds (the gateway's capability cache).

## Observe and enforce

The flow rule and the stamp are enforced per tenant. A tenant that does not enforce is observed: its calls are counted and logged as they would be decided, nothing is denied and nothing is joined into a run. The score, its headers and spotlighting are the same in both.

The default comes from `TOOLGW_ENVIRONMENT`: **a gateway enforces in every environment except `local`**, including `ci`, `hybrid-dp` and a gateway that names no environment, and observes in `local` (the compose stack and the demo).

| Variable | Meaning |
|---|---|
| `TOOLGW_OUTPUT_TAINT_ENFORCE` | `true` enforces for every tenant (`local` included), `false` observes for every tenant. Unset: the default above. |
| `TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT` | The tenants that get the opposite of the default: distinct UUIDv7 tenant ids, comma-separated, at most 256. Anything else is a boot error naming the variable. |

The platform chart renders `TOOLGW_ENVIRONMENT` (`staging`, `prod-saas`, `dedicated`), so a chart deployment enforces for every tenant unless `agp.tools.gateway.outputTaint` says otherwise: `enforce` (empty, the default, renders nothing; `true` or `false` renders `TOOLGW_OUTPUT_TAINT_ENFORCE`) and `exceptTenants` (renders `TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT`; the render fails on anything the gateway would refuse). The data-plane chart (`hybrid-dp`) has no such value yet: its gateway enforces, and only the environment variables on its deployment change that.

## Before upgrading a gateway outside local

Enforcing with unset attributes stops runs: the first live call of a run to an unset tool joins `secret` and `pii` into it, so every later call of that run to a tool with external egress is denied `taint_flow_denied`, and every later call to any other tool is denied `policy_secret_in_input` at the first gate (a run tainted `secret`, see [Tool Gateway](tool-gateway.md)).

1. List the tools the tenants' agents call: `GET /v1/policy-decisions/summary?group_by=capability` (see [Policy decisions](policy-decisions.md)); a decision row names the version too.
2. For each version, read `output_attributes.state` from `GET /v1/tools/{name}/versions/{ordinal}`. File a `tool_attributes` change request for every version that is `unset`, and have a change approver approve it before the upgrade ([Tool classification](tool-classification.md)). Give `secret` only to a tool whose output is secret: a run that receives it can call only tools without external egress, and those only where the policy does not read the level. If that cannot be done before the upgrade, upgrade with `TOOLGW_OUTPUT_TAINT_ENFORCE=false` (chart: `outputTaint.enforce: false`) or with the tenants not ready in `TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT` (chart: `outputTaint.exceptTenants`), watch `toolgw_output_taint_total{result="observed",attributes="unset"}` stay at zero for at least one run lease (and every `toolgw_taint_flow_total{result="would_deny"}` be a call you expect to be denied; the `toolgw.taint_flow_observed` WARN lines name the capability and the flow reason), then remove the override and restart the gateways.
3. Require run tokens where you can (`TOOLGW_REQUIRE_RUN_TOKEN=true`; see [Tool Gateway](tool-gateway.md), "Run tokens", for when that is possible): without them an agent can name another run of its tenant and stamp it (Limits).
4. From then on, approve the attributes of every new tool version before agents call it.

## Recovery

- A tenant whose runs are stopped: add it to `TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT` (or set `TOOLGW_OUTPUT_TAINT_ENFORCE=false` for the deployment) and restart the gateways; then approve the missing attributes and remove the override.
- Taint never comes off a run. A run stamped from an unset version keeps that taint until it ends: end it and start a new run. An approval applies only to later calls.
- A withheld output (503 `output_taint_unavailable`) cannot be fetched again: the same idempotency key answers 409, and a fresh key repeats the side effect.
- Restoring a run whose taint key was lost (`POST /v1/agents/{id}/runs/{run}/taint-resume`, see [Tool Gateway](tool-gateway.md), "Run taint and run binding"): the restore joins the taint labels on the run's decision rows, but an output taint is recorded only on the completion rows (`agp.tool.execute`: `output_classification`, `output_labels`). Include the run's completion rows' output taint in the classification and labels you declare.

## What to watch

- `toolgw_taint_flow_total{result}`: `allowed`, `denied`, `would_deny`.
- `toolgw_output_taint_total{result, attributes}`: `stamped`, `observed`, `skipped` (no run named, or not an agent), `lost`, `tenant_mismatch` (the run named is another tenant's), `unavailable`, each for `approved` and `unset` attributes. `lost`, `tenant_mismatch` or `unavailable` rising with 503s is a run-taint store problem or an agent naming runs it should not. `stamped{attributes="unset"}` counts runs stamped from an unset version.
- `toolgw_output_injection_flagged_total`: flagged outputs (scored at least 70, or too long to score in full).
- `toolgw_boot_gates{gate="output_taint"}`: `installed` when the gateway's default enforces, `off` when it observes.
- The logs `toolgw.taint_flow_denied` (info), `toolgw.taint_flow_observed` (warn) and `toolgw.output_taint_unavailable` (warn, with `cause`: `no_store`, `lost`, `tenant_mismatch`, `store` or `invalid`). None carries a tenant, run id or output text.
- The `toolgw.invoke` log line carries `output_injection_score`, `output_attributes` (`approved` or `unset`) and `output_spotlit`; `toolgw_invocations_total{stage="output_taint"}` counts withheld outputs.

## Limits

- The run id is the caller's word unless a run token names it (see [Tool Gateway](tool-gateway.md), "Run tokens"). Without a token an agent can name another started run of its tenant; with enforcement, a live call to an unset or secret-output tool then stamps that run, which is denied from then on: a denial of service inside the tenant, never a disclosure, and the agent needs the other run's id. Requiring run tokens (`TOOLGW_REQUIRE_RUN_TOKEN=true`) closes it. A tenant that does not require a run binding lets an agent name no run, so its output taint is joined nowhere.
- The score is the heuristic detector's only; the guardrail model is not asked about tool output.
- The threshold (70) is the same for every tenant. A flagged output is spotlit, never withheld or denied.
