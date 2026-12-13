# Valkey TLS, ACL user and connection pool

control-api, tool-gw and worker-temporal reach Valkey through one shared client (`internal/shared/valkey`):
a hand-written RESP2 client with TLS, AUTH and a bounded connection pool. Every Valkey store of a binary (sessions,
SCIM revocation, HITL tokens, run taint, kill snapshots, the rate limiter, the model budget) uses it, and stores of
one binary with the same address and credentials share one pool. TLS is off by default. In the `prod-saas`, `dedicated` and
`hybrid-dp` topologies of the platform chart it is required (`values.schema.json` refuses the in-chart Valkey, TLS off and an
empty `caSecretName`), and their shipped values files turn it on with the CA Secret `valkey-tls-ca`; elsewhere the operator turns it on, as below.

## Settings of each binary

Each binary reads its Valkey address and password as before, plus five new variables (prefix `CONTROL_API_`,
`TOOLGW_` or `WORKER_`):

| Variable | Meaning |
|---|---|
| `<PREFIX>VALKEY_USERNAME` | ACL user sent with the password (`AUTH user password`). Empty: `AUTH password` (the default user). |
| `<PREFIX>VALKEY_TLS` | `enabled` or `disabled` (default). There is no setting that skips certificate verification. |
| `<PREFIX>VALKEY_TLS_CA_FILE` | Absolute path to a PEM CA bundle (at most 1 MiB). Empty: the system roots (tests and local tools only; see below). |
| `<PREFIX>VALKEY_TLS_SERVER_NAME` | Name verified on the server certificate. Empty: the host of the address. |
| `<PREFIX>VALKEY_POOL_SIZE` | Connections per endpoint, 1..256 (default 16). |

| Binary | Address | Password | Options apply to |
|---|---|---|---|
| control-api | `CONTROL_API_VALKEY_ADDR` | `CONTROL_API_VALKEY_PASSWORD_FILE` (mounted Secret) | sessions, SCIM revocation, run taint, kill publisher and snapshot route, model budget |
| tool-gw | `TOOLGW_VALKEY_ADDR`, `TOOLGW_KILL_VALKEY_ADDR`, `TOOLGW_HITL_VALKEY_ADDR`, `TOOLGW_RUN_TAINT_VALKEY_ADDR` | the four `*_PASSWORD` (or `*_PASSWORD_FILE`) | all four endpoints: limiter and pre-approval counter, kill poller, HITL tokens, run taint |
| worker-temporal | `WORKER_VALKEY_ADDR` | `WORKER_VALKEY_PASSWORD_FILE` | HITL token store and kill publisher |

A companion set without `<PREFIX>VALKEY_TLS=enabled`, any option without a Valkey address, an unreadable CA file or one
without a PEM certificate, and a pool size outside 1..256 stop the binary at boot with an error naming the variable,
never its value. In the worker the new variables follow the stray rule of `WORKER_VALKEY_ADDR`: set without a workflow
that uses Valkey, they are a start error.

`<PREFIX>VALKEY_TLS_SERVER_NAME` overrides the verified name for every Valkey endpoint of the binary. Leave it empty
when a binary's endpoints have different host names (the dataplane chart's `kill.valkeyAddr` and
`valkey.externalHost`): each address's host is then verified.

## Helm values

Both the platform and the dataplane chart read:

```yaml
valkey:
  username: ""          # renders <PREFIX>VALKEY_USERNAME when set
  tls:
    enabled: false      # renders <PREFIX>VALKEY_TLS=enabled
    caSecretName: ""    # required with tls.enabled
    serverName: ""      # renders <PREFIX>VALKEY_TLS_SERVER_NAME when set
```

With `valkey.tls.enabled: true` every pod that renders a Valkey address (control-api, tool-gw, and the worker when its
kill executors are on) mounts the Secret `valkey.tls.caSecretName` read-only at `/var/run/secrets/valkey-tls-ca` and
gets `<PREFIX>VALKEY_TLS_CA_FILE=/var/run/secrets/valkey-tls-ca/ca.crt`. Nothing new renders while these values are at
their defaults. The pool size is not a chart value; set `<PREFIX>VALKEY_POOL_SIZE` through the pod environment if
needed.

The render fails:

- with `valkey.tls.enabled` on the in-chart Valkey (`valkey.enabled: true`): it serves no TLS, so TLS needs an external
  Valkey (`valkey.externalHost`);
- with `valkey.tls.enabled` and an empty `valkey.tls.caSecretName`. The control-api release image (root `Dockerfile`,
  `FROM scratch`) carries no system CA bundle, so system roots would fail every control-api handshake while tool-gw and
  the worker (distroless static, which has one) kept working. For a publicly trusted managed Valkey, put the
  provider's root CA in that Secret. A CA bundle in the image is not available yet.

The platform chart's schema refuses an unknown `valkey.tls` key. The dataplane chart has no schema, so a mistyped key
there is ignored.

The CA Secret holds one key, `ca.crt`, with one or more PEM certificates:

```sh
kubectl -n <namespace> create secret generic valkey-ca --from-file=ca.crt=./valkey-ca-bundle.pem
```

## Per environment

| Topology | Valkey | `valkey.tls.enabled` | Who turns TLS on |
|---|---|---|---|
| local, ci | in-chart `valkey:6379`, one replica on a 1Gi ReadWriteOnce volume (counters survive a pod restart) | false; true fails the render | never (no TLS in-chart) |
| staging | `valkey.externalHost:valkey.externalPort` (6379 unless set), or the in-chart one | false | the operator, with `caSecretName` (required) and `serverName` |
| prod-saas, dedicated, hybrid-dp | `valkey.externalHost:valkey.externalPort` only (the in-chart Valkey is refused) | true, required (false fails the schema) | the shipped values, with Secret `valkey-tls-ca`; the operator sets `externalHost`, and `externalPort` (for example 6380 on Azure Cache) and `serverName` where they differ |
| hybrid-control, airgap | `valkey.externalHost:valkey.externalPort` | false | the operator, with `caSecretName` |
| dataplane chart (hybrid-dp data plane) | `valkey.externalHost:6379` or `kill.valkeyAddr` (set it, and `networkPolicy.egress.valkey.ports`, for another port) | false | the operator, with `caSecretName` |
| local compose (`deploy/local`) | `valkey:6379` | not rendered | stays plain |

All three binaries switch at the same upgrade because one value drives them. Rollback outside prod-saas, dedicated and hybrid-dp: set
`valkey.tls.enabled=false`; nothing is persisted by the client. In those three the schema refuses `false`.

## Rotation

The CA bundle and the password file are read at boot only: a change needs a pod restart. Open connections are
replaced within `MaxConnAge` (5 min), and at once after a `READONLY`, `LOADING`, `MASTERDOWN` or `NOAUTH` reply.

- **CA rollover:** put a bundle holding the old and the new CA in the Secret and restart the pods; switch the server
  certificate; then remove the old CA from the bundle and restart again.
- **Password rollover:** give the ACL user two passwords (`ACL SETUSER <user> >old >new`), update the Secret and
  restart the pods, then remove the old password (`ACL SETUSER <user> <old`).

## One ACL user per release

One `valkey.username` serves every binary and endpoint of a release (per-binary users are not supported yet). A
least-privilege ACL for that user must allow every row below (`<ns>` is the session namespace, `session:` in
control-api):

| Binary | Keys | Commands |
|---|---|---|
| control-api sessions | `<ns>session:id:*`, `<ns>session:t/*`, `<ns>authn:state:*`, `<ns>opaque:*` | `SET` (EX), `GET`, `DEL` |
| control-api SCIM revocation | `<ns>session:t/*`, `<ns>session:id:*` | `SCAN`, `GET`, `DEL` |
| control-api and tool-gw run taint | `taint:run:*` | `EVAL` (scripts call `EXISTS`, `SISMEMBER`, `SADD`, `PTTL`, `PEXPIRE`, `SMEMBERS`) |
| control-api, worker kill publisher; tool-gw kill poller | `kill:*` | `GET`, `SET` |
| control-api kill coverage | `killcov:*` | `SET` (EX), `MGET` |
| tool-gw kill coverage, platform releases | `killcov:*` | `SET` (EX) |
| control-api model budget | `modelgw:*` | `INCRBY`, `DECRBY`, `GET` |
| tool-gw limiter and pre-approval counter | `rl/*`, `toolgw/preapproval/v1/*` | `INCR`, `EXPIRE`, `TTL` |
| tool-gw and worker HITL tokens | `hitl:token:*` | `SET` (PX NX), `EVAL` (calls `GET`, `SET` KEEPTTL), `DEL` |
| tool-gw replay guard | `wim:replay:*` | `SET` (PX NX) |

Hybrid data-plane gateways also write `killcov:*` (their own tenant's `toolgw` key) to the data plane's Valkey, which
nothing reads; without the grant there they log `kill.coverage_report_failed` once a minute, and nothing else changes.

Every binary also sends `AUTH` and, at boot, `PING`.

## Watching it

At boot each binary sends one `PING` on each shared client. A failure logs one WARN `valkey.boot_ping_failed` with
`prefix` (`CONTROL_API_`, `TOOLGW_`, `WORKER_`) and `class` (`tls`, `auth` or `unavailable`), never the error text, the
address or the password. Boot continues and readiness is unchanged (Valkey is not a readiness dependency); a wrong CA,
server name or ACL user shows here first. tool-gw pings its limiter, HITL and run-taint clients; its kill poller logs
its own failures (`toolgw.kill_*`).

Each binary's `/metrics` carries the client's process-wide counters:

| Metric | Results |
|---|---|
| `valkey_client_connections_total{result}` | `ok`, `dial_error`, `tls_error`, `auth_error` |
| `valkey_client_commands_total{result}` | `ok`, `reply_error`, `io_error`, `pool_timeout` |
| `valkey_client_connections_open` | gauge: connections open, idle or in use |

Watch `tls_error` and `auth_error` after a TLS or credential change. `io_error` counts dial, TLS, AUTH, timeout,
cancel and protocol failures together (a dial, TLS or AUTH failure also raises its `connections_total` result).

`pool_timeout`: one burst of commands can hold all `<PREFIX>VALKEY_POOL_SIZE` connections of a pod, across tenants;
other commands then fail closed after their deadline (at most 3 s). Raise `<PREFIX>VALKEY_POOL_SIZE` when that counter
rises. Each pod holds up to that many connections per distinct endpoint; Valkey's default `maxclients` is 10 000.
Kill coverage reports hold at most 2 of these connections at once, each for at most 1 s; no kill decision
waits on them.

Every client failure surfaces as the store's existing unavailable error, so callers fail closed as before: a session
lookup is unauthenticated, a run's taint is unavailable and the call is denied, a kill check falls back to the signed
file or denies, a budget reserve is refused.
