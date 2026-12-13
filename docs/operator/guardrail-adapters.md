# Guardrail adapters

The Tool Gateway inspects the untrusted text of a call (tool output, web and file segments) with a guardrail, under a
deadline and a fail mode per tenant and kind that is closed by default ([Tool Gateway](tool-gateway.md), model
path). Besides the model gateway's own classifier, two adapters let an operator-run guardrail do that inspection
(`internal/adapters/guardrail/httpguard`):

- **The generic guardrail contract** (`guardrail.v1`): any service that answers the contract below, such as an
  operator-run Llama Prompt Guard 2 sidecar behind a small wrapper.
- **Azure AI Content Safety Prompt Shields**, over its REST API with a subscription key.

Neither adapter is selectable in a deployed tool-gw yet: the settings that choose one, name its endpoint and key and
list its egress host do not exist yet. This page describes what they send, what they accept and how they fail.

**One adapter serves every tenant of a gateway.** Point it only at a guardrail the platform operator runs for every
tenant of that gateway: it receives every tenant's untrusted text, and its answers decide every tenant's calls. A
tenant's own guardrail (its own sidecar or its own Azure resource) needs per-tenant selection, which does not exist
yet, so do not configure such an endpoint. Each adapter is built once per gateway (or once per tenant and
kept) and shared, never built per call: it holds its own connection pool.

## The generic guardrail contract

One `POST` per kind of text per call, to the endpoint URL exactly as configured, with `Content-Type: application/json`
and, when a key is configured, `Authorization: Bearer <key>`:

```json
{"contract": "guardrail.v1", "kind": "tool_output", "segments": ["<text>", "<text>"]}
```

`kind` is `prompt`, `tool_args`, `tool_output` or `retrieval`; at most 16 segments, each cut to 64 KiB on a character
boundary. The answer is a `200` with `Content-Type: application/json`, at most 256 KiB:

```json
{"contract": "guardrail.v1",
 "classifier": {"id": "prompt-guard-2-86m", "version": "2.0.0"},
 "findings": [
   {"scores": {"injection": 97, "jailbreak": 88}, "labels": ["injection"],
    "redactions": [{"start": 0, "end": 32, "label": "injection"}]},
   {"unusable": true}
 ]}
```

- One finding per segment, in order. Scores are integers from 0 to 100 per detector; `injection` and `jailbreak` are
  the injection scores the gateway uses; other detectors move no score. Labels and detector
  names match `^[a-z][a-z0-9_]{0,31}$`; redaction offsets are bytes into the text as sent. JSON replaces each byte
  of a segment that is not valid UTF-8 with U+FFFD (three bytes), so for such a segment a redaction that ends past
  the segment's own length is refused.
- `{"unusable": true}` says the classifier could not judge that segment; under a closed fail mode it denies the call.
- The classifier on the decision row is `contract:<id>@<version>`: the id lowercase letters, digits, `.`, `_`, `-` and
  `:`, the version lowercase letters, digits, `.`, `_` and `-`. It comes from each answer, so during a rolling
  upgrade of the guardrail the two kinds of one call can be answered by two versions: the gateway then records cause
  `mixed`, and under `closed` the call is denied. Expect a short burst of such denies while an upgrade rolls.
- An unknown field, a second JSON value, another contract version, a missing or extra finding, a fractional score or a
  score outside 0 to 100 is refused.

A Prompt Guard 2 wrapper maps the model's malicious-class probability `p` to `{"injection": round(100 * p)}` per
segment.

## Azure Prompt Shields

`POST <resource endpoint>/contentsafety/text:shieldPrompt?api-version=2024-09-01` with
`Ocp-Apim-Subscription-Key: <key>`. Text of kind `prompt` is sent as `userPrompt` (one text per request) and scored
on the `jailbreak` detector; every other kind is sent as `documents` (up to five per request) and scored on the
`injection` detector. A request carries at most 10,000 characters, so a longer segment is split and scored by its
worst part; a call that would need more than 32 requests is refused. `attackDetected: true` is a score of 100, `false`
is 0. The classifier on the decision row is `azure:prompt-shields@2024-09-01`.

The request and answer shapes were taken from Microsoft's public documentation, not captured from a live account;
check them against a real Content Safety resource before relying on the adapter.

## Egress, keys and failures

- **Endpoint.** `https` only; `http` only in local and ci, never with a key, and never for Prompt Shields. No user
  info, query or fragment. Redirects are never followed and no environment proxy is used.
- **Egress allow-list.** Prompt Shields requires one: its host must be on the netutil allow-list, and every address
  dialled is checked again at connect time, so a name that resolves to a private, loopback or metadata address is
  refused. The contract adapter uses the allow-list when one is given; an in-cluster sidecar has a private address,
  which the allow-list refuses by design, so without one the contract endpoint is trusted as operator configuration,
  like the control API's classify route. Even then every address dialled is checked: link-local addresses (where
  cloud instance metadata answers, `169.254.169.254`), AWS's IPv6 metadata address `fd00:ec2::254`, unspecified and
  multicast addresses are refused; private and loopback addresses are allowed.
- **Key.** Named by reference and read from the secret provider at the start of every inspection (one kind of one
  call; a Prompt Shields inspection of several requests reads it once), so a rotated key is used by the next call. It
  is never sent over `http`, never logged, never in an error and never on the decision row. A key that cannot be
  read, or that holds a space or a control character, fails the inspection without a request.
- **Failures.** A timeout, any status but `200`, a non-JSON media type, an answer over its size bound or one the
  adapter refuses fails the inspection. The gateway then applies the kind's fail mode: closed (the default) denies the
  call with reason `guardrail_unavailable`; open scores it with the heuristic alone and says so. A `404` is a failure
  like any other status; neither adapter ever reports a tenant as not entitled.
- **Shared quota, no retry.** All tenants of a gateway share the adapter's key and, for Prompt Shields, the Azure
  resource's quota: one tenant's large calls can throttle every tenant and, under `closed`, deny their calls. There is
  no retry, cache or circuit breaker: a guardrail that does not answer costs each call up to its kind's deadline.

## When the guardrail is failing

The gateway logs the WARN line `toolgw.guardrail_unavailable` once per kind with an unscored segment, with
`capability`, `kind`, `fail_mode` and `cause`: `deadline` (no answer within the kind's deadline), `error` (the adapter
failed), `malformed` (the answer broke the result's bounds), `unusable` (no injection score for a segment) or `mixed`
(two classifiers in one call). The adapter's own class of failure, `httpguard.Reason`, is logged with the adapter's
name once an adapter can be selected; it is never the error's text.

| Reason | Likely cause | Action |
|---|---|---|
| `credential_unavailable` | the key reference names no secret, or the secret is empty, over 512 bytes or holds a space or control byte | fix the secret; the next call reads it, no restart |
| `credential_refused` | the guardrail answered 401 or 403: a wrong, expired or rotated-away key | put the current key in the secret; the next call reads it, no restart |
| `throttled` | the guardrail answered 429: its quota, shared by every tenant of the gateway, is spent | raise the quota or reduce the traffic; set `open` for the kind meanwhile |
| `status` | any other status but 200: the guardrail is down, misrouted (404) or failing (5xx) | check the guardrail and its URL |
| `transport` | no connection, a refused or untrusted TLS certificate, a refused address, or no complete answer before the deadline | check the guardrail's reachability, certificate and egress allow-list |
| `answer` | the answer broke the contract (media type, size, JSON, version, counts, classifier) | check the guardrail's version against this page |
| `request` | the call was refused before sending: an unknown kind, more than 16 segments, or a Prompt Shields plan over 32 requests | none for the guardrail; a call this large is denied under `closed` |

A key fix needs no restart, because each inspection reads the key. A change of endpoint or allow-list needs a tool-gw
restart. While the guardrail is down, the stopgap is the fail mode `open` for the affected tenant's kind
(`TOOLGW_GUARDRAIL_STAGES`, also applied at restart): its calls are then scored by the heuristic alone, and the
decision row says so.
