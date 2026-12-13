# Runtime adapters

This playbook documents the runtime SPI and the directory convention every
runtime adapter follows.

## The SPI

`internal/exec/runtime` defines the runtime SPI:

```go
type Runtime interface {
    Start(ctx, StartRequest) (AgentRun, error)
    Resume(ctx, ResumeRequest) error
    Cancel(ctx, CancelRequest) error
    Events(ctx, types.AgentRunID) (<-chan RuntimeEvent, error)
}
```

`runtime.Manager` implements `Runtime`. It:

1. Denies before any side effect: `agp.core` pack off is `ErrNotFound` (404),
   no tenant or actor in the context is `ErrUnauthenticated` (401), a role without
   `agent.manage` is `ErrForbidden` (403), and a request whose `tenant_id` differs
   from the authenticated tenant is `ErrNotFound`. Invalid input is `ErrInvalid` (400).
2. Persists the `AgentRun` in the agent registry store (`agent_runs`, owned by
   the agent registry) through a `RunStore`, with a redacted audit row and a
   `PlatformCloudEventV1` in the same transaction, and only then calls the adapter.
3. Ends runs: `Cancel` stops the adapter inside the row-locked transition that
   writes `cancelled`; terminal adapter events (`run.succeeded`, `run.failed`) are
   persisted by the Manager's run supervisor. An adapter `Start` error records the
   run as `failed` and returns `ErrUnavailable` (503).

`ToErrorV1` maps every SPI error to its HTTP status and `ErrorV1` code with fixed
messages. This SPI has no HTTP route; the registry's `POST /v1/agents/{id}/runs`
remains the public surface.

### Idempotency and cancellation

- `Start` is idempotent per `(tenant, idempotency_key)`: a retry returns the same
  run and does not dispatch the adapter again. Reusing a key with a different
  version, purpose or environment, or for another mutation, is `ErrConflict` (409).
- `Cancel` is idempotent: on a terminal run (`cancelled`, `succeeded`, `failed`) it
  returns nil, does not call the adapter and writes no audit row or event. A second
  Cancel never starts a new run. Concurrent cancels collapse to one transition.
- Start/Cancel race: the run is committed, so a retried Start can return it and a
  Cancel can reach it, before `adapter.Start` runs. After `adapter.Start` returns,
  the Manager re-reads the run with `RunStore.Settle`, a row-locked read that waits
  for any in-flight Cancel to commit. If the run has already ended, the Manager
  cancels the adapter run and does not supervise it. A Cancel that arrives after
  that check reaches the started adapter run directly, so no window remains.
- Cancel after the adapter finished: the store transition is a compare-and-set on
  `running`. Inside it, Cancel calls `adapter.Cancel` and then reads the adapter's
  final event. If the adapter had already emitted `run.succeeded` or `run.failed`,
  that outcome is persisted instead of `cancelled`, so the stored state always
  matches the adapter's final event. Adapter contract: once `Cancel` returns nil for
  a known run, that run's `Events` stream ends with a terminal event.
- `Resume` of a terminal run is `ErrPrecondition` (412); a replayed resume key is a
  no-op. Resume input goes to the adapter only; it is never persisted or emitted.

### Events written

| Transition | Audit action | CloudEvent type |
|---|---|---|
| start | `agp.agent.run.start` | `agp.agent.run.started` (same type as the registry's HTTP start) |
| resume | `agp.agent.run.resume` | `agp.agent.run.resumed` |
| cancel | `agp.agent.run.end` | `agp.agent.run.cancelled` |
| adapter success / failure | `agp.agent.run.end` | `agp.agent.run.succeeded` / `agp.agent.run.failed` |
| taint lost (supervisor) | `agp.agent.run.taint_lost` | `agp.agent.run.taint-lost` |

Event source is `urn:pingalert:agentguard:agp:agents`, the same source the registry uses,
so each `agp.agent.run.*` type has exactly one source. A cancel that loses to an
adapter outcome is written as `agp.agent.run.succeeded` or `agp.agent.run.failed`
under the cancel's idempotency key. Payload values are strings only
(`audit_crypto.payload_safe` rejects numbers, booleans and UUID-shaped strings) and
carry `envelope_sha256`, the digest of the derived `ActionEnvelopeV1`.

## Directory convention

Every runtime adapter lives in exactly one directory:

```
internal/adapters/runtime/<name>/
```

- `<name>` matches `^[a-z][a-z0-9_]{0,31}$`. The registry rejects any other name.
- The package exports `const Name = "<name>"`, equal to the directory name. The Go
  package name is the directory name without underscores (`openai_agents` is
  package `openaiagents`).
- The package exports a constructor usable as a `runtime.Factory`
  (`func() (runtime.Adapter, error)`): `New` directly, or `Factory(config)`.
- The adapter implements `runtime.Adapter` (`Start`, `Resume`, `Cancel`, `Events`
  over an already persisted `AgentRun`). `Start` must not block on completion;
  `Start` and `Cancel` must be idempotent; `Cancel` of an unknown or ended run is nil.
- Events use only the closed `runtime.EventType` vocabulary. `Data` holds redacted,
  string-valued metadata: never prompts, model output, tool arguments or credentials.
- Adapters register explicitly in the composition root. There are no `init()`
  side effects, so an unregistered name is `ErrUnknownAdapter`:

```go
registry := runtime.NewRegistry()
_ = registry.Register(noop.Name, noop.New)
manager, err := registry.NewManager(noop.Name, runtime.NewPostgresRunStore(db), runtime.WithPack(packEnabled))
```

- Import rules: an adapter may import `internal/exec/runtime` and `internal/shared`.
  It never imports `internal/modules/...`. `internal/exec/runtime` never imports an
  adapter; only tests in the external `runtime_test` package do.
- `TestShippedAdaptersFollowDirectoryConvention` in
  `internal/adapters/runtime/noop/adapter_test.go` fails if a directory under
  `internal/adapters/runtime/` is not a registered, shipped adapter whose `Name`
  equals the directory name.

## Shipped adapters

| Directory | Purpose |
|---|---|
| `noop` | Does no work. Start emits `run.started`; the run idles until resumed or cancelled. |
| `script` | Deterministic, for tests. Plays a `Script` of `run.output` and `run.awaiting_input` steps, optionally ending in `run.succeeded` or `run.failed`. `ParseFixture` loads `internal/exec/runtime/testdata/noop-start.json`. |
| `openai_agents` | Reference stub. It replays a recorded OpenAI Agents SDK stream and maps vendor events to runtime events, keeping vendor event names and dropping text. `ModeLive` is rejected with `ErrLiveUnsupported`. |

The `openai_agents` stub never calls a paid API. `TestOpenAIAgentsStubOpensNoSocket`
fails CI if `stub.go` imports a network, TLS, process or vendor SDK package, or if a
run touches `http.DefaultTransport`. A live vendor adapter, its SDK and Envoy egress
are out of scope.

## Adding an adapter

1. Create `internal/adapters/runtime/<name>/` following the convention above.
2. Add it to the `shipped` map in `TestShippedAdaptersFollowDirectoryConvention`.
3. Test it against recorded fixtures only. Default CI never calls a paid model API.
4. Register it in the composition root behind the `agp.core` pack.

## Verification

```
go test ./internal/exec/runtime -run 'Test(SPIMock|CancelIdempotent)$' -count=1
go test -tags=integration ./internal/exec/runtime -run TestStartNoopRunWritesAgentRun -count=1
go test ./internal/adapters/runtime/... -count=1
go run ./tools/importcheck ./...
```

## Known limitations

- Duplicated registry logic (a known duplication): the runtime
  writes the registry's `agent_runs` table directly, because `internal/exec` may
  not import `internal/modules/governance`. The INSERT, audit action, event type,
  dataschema, advisory lock and outbox-key replay are identical to the registry's.
  Known differences:
  - The envelope purpose is `agent.runtime` rather than `agent.registry`.
  - The envelope environment is the run's environment rather than the actor's.
  - Event data adds `runtime_adapter`.
  - Replaying a key with a different purpose or environment returns 409 here; the
    registry returns the prior run.
  - A key first used by the registry's HTTP start replays that run here and does
    not start an adapter.

  A shared run-mutation emitter behind a published port is follow-up work.

- Supervision is in-process. Terminal adapter outcomes are persisted by the
  goroutine the Manager starts on `Start`. After a process restart, a replayed
  `Start` does not re-attach a supervisor. Durable supervision belongs to the
  Temporal worker.
- `EventLog` is in memory. Event streams are not durable; the durable record is the
  `AgentRun` row plus its audit rows and outbox events.
