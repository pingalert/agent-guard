# Tenant event subscriptions

A tenant administrator subscribes an HTTPS endpoint to the tenant's outbox events through
control-api: `POST /v1/event-subscriptions`, `GET /v1/event-subscriptions`, `GET /v1/event-subscriptions/{id}` and
`DELETE /v1/event-subscriptions/{id}` (`api/openapi/fragments/cx-event-subscriptions.yaml`). The routes belong to the
`agp.core` pack. With the pack off, every route is 404.

A subscription names:

- one to 32 distinct outbox event types (`agp.*` or `platform.*`, with two to six lowercase segments after the
  prefix). Names are checked by shape only, so a type that is never emitted is accepted and receives nothing until
  an event catalogue replaces the shape check, which does not exist yet;
- an HTTPS endpoint that the operator's allow-list admits (below);
- the name of its signing secret, which is held by reference and never as a value (below);
- the format, `cloudevents` (the default), `ocsf`, `sentinel` or `secops`. An `ocsf` subscription names exactly the
  one type `platform.audit.recorded` and receives the tenant's audit chain as OCSF records (below, "The OCSF audit
  stream"); `sentinel` and `secops` subscriptions name the same one type and send the same stream to Microsoft
  Sentinel or Google Security Operations (below, "Vendor SIEM sinks"); `platform.audit.recorded` is refused with any
  other format or beside any other type.

Rows live in the governance table `event_subscriptions` (migration 0038), under FORCE row-level security on the
tenant. A deleted subscription is kept as a record in state `deleted`; the only change ever made to a row is active
to deleted. There is no update: to change a subscription, delete it and create a new one.

Delivery is outbox-publisher's second loop (see Delivery below). It is off unless the operator turns it on; while it is off
a stored subscription has no effect.

## The allow-list: `CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS`

| Setting | Meaning |
|---|---|
| Format | Comma-separated exact lowercase `host:port` entries, for example `hooks.example.com:443,events.example.org:8443`. Spaces around entries are ignored. |
| Unset or empty | An empty list: every create is refused with 400 and the detail `endpoint_not_allowed` (fail closed). Reads still work. |
| Boot refusal | A malformed entry (no port, upper case), or a private, loopback, link-local, metadata or other special-purpose entry, stops control-api at boot with an error naming the variable. |

The list is https only; there is no setting that allows plain http. **Private ranges are always refused**, in every
environment including SaaS, dedicated, hybrid and air-gapped installs: an entry for one stops the boot, and an endpoint
that names one is refused at create. A public name that resolves to a private address is refused only at delivery
(`DialControl`), not at create: creation never touches the network.

In a chart install, `controlApi.eventSubscriptions.allowedHosts` sets this variable, and the same list goes to the
publisher once its delivery is on (below, "Chart values"). The list is empty by default, so every create is refused
until you fill it. The render refuses an entry that would stop a binary at boot, any IP address (public ones too) and
the vendor token hosts.

Narrowing the allow-list leaves stored subscriptions active. Delivery re-checks every subscription with `ValidEndpoint`
before each send and ends any delivery that fails it dead with the reason `endpoint_refused`; a tenant administrator
then deletes the subscription and creates a new one.

## What an endpoint may contain

An endpoint is stored only when it begins `https://`, is at most 2048 bytes, has no query string, fragment or `@`
(and so no userinfo), contains no credential word (`password`, `secret`, `token`, `authorization`, `credential`,
`bearer` and known key prefixes), carries no capability token in its path, and passes the allow-list.

**An endpoint must not carry a credential.** A capability URL, whose path is itself the secret (Slack, Teams and
Discord incoming webhooks, for example), is refused: the receiver authenticates deliveries by their HMAC signature,
not by a secret URL. The endpoint is not a secret: tenant administrators and auditors can read it, and it
stays in the retained record.

Detection is a heuristic: a token that never forms a run of 16 or more characters mixing letters and digits (a UUID, a
letters-only token, or a base64url token split by - or _) is not refused. Whether or not it is refused, a URL whose
path is itself the credential must not be used.

The token rule looks at the path only. The host is not checked, because each `host:port` is vetted on the operator's
allow-list: an AWS Lambda function URL (`https://<url-id>.lambda-url.<region>.on.aws/`) is accepted once its host is
listed.

## Signing secrets

The request body names a secret by a plain lowercase name (`[a-z0-9][a-z0-9._-]{0,62}`, no `..`, no credential word).
The stored reference is always

    tenants/<tenant_id>/event-subscriptions/<name>

built from the authenticated tenant, so a tenant can never name another tenant's secret or a platform secret. The
table's CHECK ties the prefix to the row's tenant. No secret value is accepted, stored, logged or audited.

Tenants cannot provision secrets themselves. The operator places each secret in outbox-publisher's webhook secret
directory (`OUTBOX_WEBHOOK_SECRET_DIR`): the operator projects the tenant secret's key to the path `tenants/<tenant_id>/event-subscriptions/<name>`
under the publisher's secret directory. A Kubernetes Secret key cannot contain `/`, but the path it is mounted at can:
the Helm chart mounts one Secret whose keys are the plain names (below, "Chart values").

## The cap

A tenant has at most 20 active subscriptions. The 21st create is 429 `ERROR_CODE_V1_RESOURCE_EXHAUSTED` with the
message `subscription limit reached`, and nothing is written. The insert trigger counts under a per-tenant lock, so
concurrent creates cannot pass the cap. Deleted subscriptions do not count.

## Roles

| Action | Capability | Roles |
|---|---|---|
| Create, delete | `entitlement.manage` | admin |
| List, read | `entitlement.manage` or `audit.read` | admin, auditor |

Every other role gets 403. Create and delete need an `Idempotency-Key`; a replay of the same key and body returns the
same subscription (create, in its current state) or 204 again (delete), and any other use of the key is 409.

## Audit and events

Every create and delete writes, in the same transaction:

- an audit row, action `agp.event_subscription.create` or `agp.event_subscription.delete`, resource
  `event_subscription`, outcome `success`;
- a CloudEvent, `agp.event-subscription.created` or `agp.event-subscription.deleted` (hyphenated, as the CloudEvents
  contract requires), source `urn:pingalert:agentguard:agp:event-subscriptions`, whose subject is the subscription id.

Their payload holds the event types, the format, `endpoint_sha256`, `request_sha256` and `envelope_sha256` (and
`state` on delete). It never holds the endpoint, the secret reference, an id or a tenant.

Refusals (400, 403, 404, 429) write nothing. They are visible only as status classes in
`control_api_requests_total{group,result}` on the governance plane; there is no per-reason refusal counter.

## Delivery

outbox-publisher runs a second loop beside its install-wide sink, for the tenant it serves (`OUTBOX_TENANT_ID`). It
is off unless all of these are set; a bad value stops the publisher at boot:

| Variable | Meaning |
|---|---|
| `OUTBOX_WEBHOOKS_ENABLED` | `true` turns delivery on. Any other value, or none, leaves it off. |
| `OUTBOX_WEBHOOK_ALLOWED_HOSTS` | The publisher's own allow-list, in the same format and with the same rules as control-api's. It should equal control-api's list plus, for the vendor sinks, the token endpoints' hosts (`login.microsoftonline.com:443`, `oauth2.googleapis.com:443`). Never add the token hosts to control-api's list, where a tenant could name them as an endpoint. An endpoint outside it is never sent to. |
| `OUTBOX_WEBHOOK_SECRET_DIR` | An absolute directory holding the signing secrets at `tenants/<tenant_id>/event-subscriptions/<name>`. Only the publisher's own tenant's names are read, through `os.Root`: a path or symbolic link that leads outside the directory is refused, and one that stays inside it (a Kubernetes projected volume's `..data/` links) is followed. Each publisher's directory must hold only `tenants/<OUTBOX_TENANT_ID>/event-subscriptions/`: never project another tenant's secrets into it. |

### Chart values

| Value (`deploy/helm/platform/values.yaml`) | Default | Meaning |
|---|---|---|
| `controlApi.eventSubscriptions.allowedHosts` | `[]` | The allow-list, a list of lowercase `host:port` with public DNS names: no IP address, no private name, no vendor token host. It sets `CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS` and, with delivery on, `OUTBOX_WEBHOOK_ALLOWED_HOSTS`. |
| `outboxPublisher.webhooks.enabled` | `false` | Turns delivery on. |
| `outboxPublisher.webhooks.secretName` | `""` | The Secret holding the signing secrets, one key per name (`<name>`, no path). It must be a Secret of its own: a tenant can name any key in it. |
| `outboxPublisher.webhooks.tokenHosts` | `[]` | For the vendor sinks: `login.microsoftonline.com:443`, `oauth2.googleapis.com:443` or both, added to the publisher's list only. |

The render fails when delivery is on without `outboxPublisher.enabled`, an allowed host, a Secret of its own, or an
install tenant. The install tenant needs an OIDC identity provider (`idp.protocol: oidc` and `idp.issuer`), and in
`local` and `ci` also `tenant.id`. So `hybrid-dp`, whose values set no identity provider, refuses delivery:
subscriptions belong to the control plane, so turn it on there. `airgap` refuses the publisher itself.
The render recognises only the Secrets of the publisher, control-api and the SIEM export; it cannot tell that another
Secret is in use.

The list alone does not deliver. With `allowedHosts` set and delivery off, tenants can create subscriptions, but nothing
is sent and each delivery log stays empty. **Turning delivery on sends the backlog:** every event of a subscribed type
emitted since each active subscription was created, and for an audit stream every audit row since then. Tell the
receivers first, or have the tenants delete and create the subscriptions again just before.

To turn delivery on:

1. Have the publisher running. It needs `outboxPublisher.enabled`, `image` (a digest), `sinkURL`, `sinkAllowedHost` and
   `secretName`, a Secret with the keys `tenant-id`, `database-url` and `sink-token`. The install-wide sink is required
   even when you want only tenant subscriptions.
2. Create the signing Secret in the release namespace, with one key per name your tenant's subscriptions use. A
   subscription whose `secret_ref` ends in `/orders-hook` needs the key `orders-hook`.
3. Check that the key `tenant-id` of the publisher's own Secret is the install's tenant, the value of
   `CONTROL_API_INSTALL_TENANT_ID` in the rendered control-api Deployment.
4. Set the values and upgrade. The publisher's NetworkPolicy then admits egress to public addresses on the ports of the
   list. A NetworkPolicy cannot name a host: the publisher itself refuses unlisted hosts and private addresses.
5. Read a subscription's delivery log after the next event of its type.

The whole Secret is mounted read-only, so keep only this tenant's signing secrets in it. A key added or replaced later
reaches the publisher without an upgrade, once the kubelet refreshes the mount (about a minute).

| What you see | Cause | What to do |
|---|---|---|
| The install-wide sink works, and deliveries are pending with `secret_unavailable` | The signing Secret or its key is missing, empty or misspelt. The Secret is optional to the pod, so the publisher runs without it. | Create or correct it. No restart is needed: a pending delivery succeeds at its next attempt, at most an hour later. One that is already dead (12 attempts, about five hours) needs a replay, and a halted stream a resume. |
| Delivery is on, but the delivery logs stay empty after new events | `tenant-id` in the publisher's Secret is another tenant: the publisher serves that tenant, not yours. | Correct the key, then run `kubectl rollout restart deployment/outbox-publisher` in the release namespace: the id is read at start. The events since each subscription was created are then sent, so no replay is needed. |

### The delivery loop

Every second the loop:

1. marks each newly committed outbox event of the tenant once, and queues one delivery for each active subscription
   of the event's type that existed when the event was emitted (the time in its UUIDv7 id); events emitted before a
   subscription was created are never delivered to it;
2. takes up at most 50 due deliveries, oldest first. Each take-up is counted, and the delivery's next attempt time
   set, in a short transaction before the send; the outcome is recorded in another after it. No lock or transaction
   is held across a send, and a delivery whose outcome could not be recorded is not sent again before its backoff. A
   subscription whose attempt ends in a retry is not tried again in the same pass, so one failing receiver costs a
   pass at most one attempt (10 s) per subscription. A suspended or offboarding tenant's deliveries wait, untried,
   until the tenant is active again.

For each delivery it checks, in this order, and nothing is sent unless every check passes: the subscription is still
active; the stored event is a valid CloudEvent of the tenant and of the queued type; the endpoint passes
`ValidEndpoint` under the publisher's allow-list; the secret reference is the tenant's own; the secret can be read.
Then it POSTs the CloudEvent (`Content-Type: application/cloudevents+json`) with these headers:

| Header | Value |
|---|---|
| `X-Ent-Delivery-Id` | The delivery's id. A replay has a new one. |
| `X-Ent-Timestamp` | Unix seconds. |
| `X-Ent-Nonce` | 32 lowercase hex characters, new for each attempt. |
| `X-Ent-Signature` | `v1=` and the hex HMAC-SHA256, keyed by the subscription's secret, of `<timestamp>.<nonce>.<body>`. |

The delivery id and the URL are not signed: a receiver dedupes only on the signed body's `tenantid` and
`idempotencykey`. To test a receiver: the key `placeholder-signing-key-not-a-secret`, the timestamp `1796202000`,
the nonce `0123456789abcdef0123456789abcdef` and the body `{"specversion":"1.0"}` give the signature
`v1=75364531c0a347dd33c4abfec6e2a4f5817ae2484eb650584e1f8ab9a238d1cf`.

The signature is the one the SIEM export uses (`internal/shared/audit/archive`, `Sign`): a receiver checks it with
`VerifySignature` or the same steps (well-formed headers, a timestamp within its allowed skew, an unseen nonce, a
constant-time compare). Delivery is at least once and in no guaranteed order: a receiver dedupes on the CloudEvent's
`tenantid` and `idempotencykey`.

The connection: every name is resolved again for each connection, and every address it resolves to must be public
(netutil's `DialControl`; a name that resolves to a private, loopback, link-local or metadata address is refused);
only the checked address is dialed; TLS 1.2 or later is verified against the original name; there is no proxy; a
redirect is never followed.

Outcomes:

| Result | The delivery |
|---|---|
| 2xx | `delivered`. |
| 3xx | `dead`, `redirect_refused`. |
| 408, 429, 5xx, a transport error or a timeout (10 s) | retried after 30 s, doubling to at most one hour, `receiver_unavailable`. |
| Any other status | `dead`, `receiver_rejected`. |
| An address refused at dial time | `dead`, `address_refused`. |
| The endpoint fails `ValidEndpoint` | `dead`, `endpoint_refused`. |
| The secret cannot be read | retried as above, `secret_unavailable`. |
| The subscription was deleted | `dead`, `subscription_deleted`. |
| The stored event is gone or invalid | `dead`, `outbox_row_missing` or `invalid_event`. |

After 12 attempts (about five hours) a retried delivery is `dead` with its last reason: it is never retried silently
forever. A take-up counts even when its outcome could not be recorded; a delivery taken up 12 times without a
recorded outcome is `dead` at its next take-up, before any send, with its last recorded reason
(`receiver_unavailable` when none was). Every dead delivery (the dead letter) writes an audit row, action `agp.event_delivery.dead_letter`, actor
`publisher`, outcome `failed`, with the reason and the event type. The loop logs only `webhook delivery cycle failed`,
never an endpoint, a secret or a receiver's answer, and the delivery log stores only the state, the attempt count,
the last HTTP status and the reason.

To rotate a signing secret, place the new secret under a new name, create a subscription that names it, then delete
the old subscription. Replacing a secret's file in place takes effect from the next attempt: a receiver still
checking with the old secret answers 401, so those deliveries end `dead` `receiver_rejected`, and the tenant replays
them once the receiver has the new secret.

## Delivery log and replay

| Route | Capability | |
|---|---|---|
| `GET /v1/event-subscriptions/{id}/deliveries?after=<delivery id>&order=<asc or desc>&state=<state>` | `entitlement.manage` or `audit.read` | The subscription's deliveries (active or deleted subscription), 100 at a time, lowest (oldest) id first, or highest first with `order=desc`. `after` is the last id read: the next page continues in the same order. `state` keeps only `pending`, `delivered` or `dead` deliveries. All three are optional; a repeated, unknown or malformed parameter is 400. |
| `POST /v1/event-subscriptions/{id}/replay?from_cursor=<delivery id>` | `entitlement.manage`, `Idempotency-Key` | 202 `{"replayed": n}`: a new pending delivery for each delivered or dead first delivery from that id on (inclusive), at most 500, skipping any with a replay still pending. |

To see what failed last, read `?order=desc&state=dead`. A delivery that settles while you page through one state
may be missed: read again from the start, or without `state` for the complete log. A read with `state` that takes longer
than ten seconds (few matches in a very long log) is stopped and answers 503; read without `state` instead.

A replay is per tenant: another tenant's subscription is 404, and a deleted subscription is 404 (nothing is sent to it
again). Each replay writes an audit row (`agp.event_subscription.replay`) and the CloudEvent
`agp.event-subscription.replayed`, whose data records the count. A replay of the same key returns the recorded count;
the key with another cursor is 409. To replay more than 500, call again with a later `from_cursor` taken from the
log.

Rows of `event_deliveries` and `event_delivery_fanout` (governance 0044) are kept; a delivered or dead row never
changes. Their retention is not implemented yet, nor is that of deleted subscriptions.

## The OCSF audit stream

An `ocsf` subscription streams the tenant's audit chain from its creation on (its creation included; a row committed
concurrently with it may precede it) to its
endpoint, as signed batches of OCSF 1.3.0 API Activity records. It uses the same
endpoint rules, allow-list, signing secret and publisher switch as deliveries (`OUTBOX_WEBHOOKS_ENABLED`); nothing
else is configured. outbox-publisher runs the stream in its own loop beside webhook delivery, once a second.

The stream keeps a cursor per subscription (shared migration 0030, `audit_stream_cursors`). It sends at most 100
rows (1 MiB) per POST and moves the cursor past a batch only on a 2xx. A transport error, 408, 429 or 5xx, or a
signing secret not yet placed, retries the same batch with the delivery backoff (30 s doubling, at most an hour), so
delivery is at least once and in order, and a slow receiver only makes the stream lag: the rows wait in the audit
chain, nothing queues. A redirect, any other 4xx, an endpoint the allow-list no longer admits, a refused address, or
a batch still failing after 12 attempts halts the stream (the dead letter): one `agp.event_delivery.dead_letter`
audit row with `event_type` `platform.audit.recorded`, and nothing more is sent until it is resumed. A suspended or
offboarding tenant's stream waits; a deleted subscription's stream stops for good.

| Route | Capability | |
|---|---|---|
| `GET /v1/event-subscriptions/{id}/stream` | `entitlement.manage` or `audit.read` | The stream: `state` (`active` or `halted`), `start_sequence`, `cursor_sequence`, the attempt count, last status and reason, the delivered counts, and `next_event_id` with `oldest_pending_at`, the first row not yet delivered (now minus `oldest_pending_at` is the lag). `next_attempt_at` is set while the stream is active and its subscription is not deleted. 404 for a subscription that is not `ocsf`, `sentinel` or `secops`. |
| `POST /v1/event-subscriptions/{id}/stream/resume?from_event=<audit event id>` | `entitlement.manage`, `Idempotency-Key` | 200 with the stream. Without `from_event` it resumes at the cursor; with it, the stream rewinds to just before that event (one of the tenant's own, recorded after `start_sequence` and no later than the first row not yet delivered) and sends from there again. It never skips a row. A resume of an active stream sends at once and restarts its 12-attempt budget. |

A resume writes an audit row (`agp.event_subscription.stream_resume`) and the CloudEvent
`agp.event-subscription.stream-resumed`, whose data records the previous state and the new cursor; a replay of the
key returns the stream, the key with another `from_event` is 409. After fixing a receiver that refused a batch,
resume without `from_event`. A resume never skips a row: a batch the receiver refuses again halts the stream again at
the same cursor, with one more dead-letter row. A receiver must accept a body of up to 1 MiB (1,048,576 bytes) holding
up to 100 records, and any single record whatever its size (a body always carries at least one). If a row can never
be accepted, recover this way: delete the subscription; create a new subscription of the same format, which starts at the audit
head at its creation; and export the window from the halted stream's `oldest_pending_at` to the new subscription's
creation with `POST /v1/audit/exports` (signed HTTPS or Splunk HEC, not OCSF). The old stream stays
readable on its stream route. To send a range again (a receiver lost data), resume with the first event to resend;
receivers dedupe on each record's `metadata.uid`. Rows of `audit_stream_cursors` are kept, with those of deleted
subscriptions.

Monitoring: a halted stream shows `state` `halted` on the stream route and a dead-letter audit row; a stream that
lags shows an old `oldest_pending_at`. The publisher logs only the fixed line `audit stream cycle failed`. Stream
metrics and alert rules are not available yet.

## Vendor SIEM sinks

A `sentinel` or `secops` subscription is an audit stream exactly like an `ocsf` one (the section above: the cursor,
the 100-row batches, the retries, the halt and dead letter, the stream and resume routes, the recovery), sent to the
vendor's ingestion API instead of a signed endpoint. Built and tested against local fakes only; check
the vendor side against a test tenant before relying on it.

| Format | Vendor | Endpoint (the ingestion origin, no path) | Credential document (`secret_ref`) | Token endpoint on the publisher's allow-list |
|---|---|---|---|---|
| `sentinel` | Microsoft Sentinel, Azure Monitor Logs Ingestion API | the data collection endpoint's or rule's logs ingestion origin, `https://{name}.{region}-1.ingest.monitor.azure.com` | `{"tenant_id","client_id","client_secret","dcr_immutable_id","stream_name"}` | `login.microsoftonline.com:443` |
| `secops` | Google Security Operations, Ingestion API (UDM events) | the regional ingestion origin, `https://malachiteingestion-pa.googleapis.com` or a regional one | the service account's JSON key file with `"customer_id"` added | `oauth2.googleapis.com:443` |

The ingestion host goes on both allow-lists (control-api's, checked at create, and the publisher's); the token
endpoint's host on the publisher's. A token endpoint the publisher's list does not admit halts the stream
(`endpoint_refused`) before any request. The credential document is placed like a signing secret, under
`tenants/<tenant_id>/event-subscriptions/<name>`; replacing it in place takes effect at the next attempt, with a new
access token. The publisher keeps access tokens in memory only, until five minutes before they expire.

What the stream route shows for a sink: a refused credential (the token endpoint answered 400 or 401) and an
ingestion 401 (after one token replacement), 403 (a missing role), 404 (no such rule, stream or instance), 413 or
other 4xx halt with `receiver_rejected` and `last_status` set to that status; 429, 5xx and transport errors retry
(`receiver_unavailable`); a credential document the sink cannot use waits as `secret_unavailable`. To tell a token
refusal from an ingestion refusal, check the credential first (a token refusal is usually 400 or 401 and comes before
any data is sent) and the vendor's ingestion logs for the subscription's endpoint. After fixing the cause, resume
the stream; nothing was skipped.
