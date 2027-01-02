# gosec triage

This file is the gosec allowlist that `scripts/sec/run_appsec.py` enforces:

- **HIGH or MEDIUM findings fail CI** unless a row below lists the same rule, anchored on the line gosec reports, with
  a verdict starting `FALSE POSITIVE` or `ACCEPTED`.
- **Other verdicts** (`REAL`, `untriaged`) never excuse a finding or a `#nosec` annotation. Their rows are checked for
  shape only.
- **LOW findings** are reported and never fail.
- **Row format:** every row whose first cell starts with a rule id has the form
  `| rules | path.go `anchor` | verdict | reason |`: a repository-relative Go file, one space, and the backticked
  anchor. No line numbers: the old `path.go:line` form, or any other shape, rejects the whole file (fail closed).
- **Anchors:** the anchor is the whole triaged line, code and comment, with runs of whitespace as one space, cut only
  before the line's first backtick or `|` (a cell cannot hold either). The checks find the one line of the file whose
  own anchor equals the row's, by equality, not by a part of the line. An allowing row fails if no line or more than
  one line matches. A row whose reason starts with `#nosec` must have `#nosec` in its anchor, and that line's
  `#nosec` must name every rule of the row. Any other allowing row must anchor on the line gosec reports (the first
  line of a multi-line statement), and that line must hold the construct its rules name.
- **Every annotation has a row:** each rule named by a `#nosec` in tracked Go code must be named by an allowing row
  anchored on that line, and a `#nosec` that names no rule is not allowed.
- **Moving code:** a triaged line that moves within its file keeps its row, and so does a whitespace change. Any edit
  of the line's code or comment (a reason extended in source included), a move to another file, or a second line with
  the same text means updating the row, which is a reviewed change.

Scanner: gosec 2.29.0, pinned in `ci/checksums.lock`. The darwin-arm64 tarball sha256 is
`7ab6a92c1983b7cb9df12b3ac20fb270afa43cfa12a143c354edae3109c763e5`.
CI runs `gosec -quiet -no-fail -fmt json -out <report> ./...`; with `-no-fail`, a non-zero exit
means a scanner error.

gosec reports one package load error, from `tools/importcheck/testdata/invalid_dataplane_import.go`, a deliberately
invalid fixture. Load errors are counted and reported.

## False positives suppressed in source

Each of these has a line-level `// #nosec <rules> -- <reason>` on the anchored line; none is
file-wide. gosec does not report them, so these rows document the triage; they are not needed
by the floor. Where gosec flags one expression under several rules, all of them are named.
Lines with a HIGH finding come first, then lines with MEDIUM findings only.

### Lines with a HIGH finding

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G703 G304 | ci/version-check/contract.go `f, err := os.Open(path) // #nosec G304 G703 -- CI-only tool; paths are VERSION_CHECK_HOME/ASSETS joined with compiled-in asset names or traversal-checked archive members` | FALSE POSITIVE | `#nosec`: CI-only tool; paths are VERSION_CHECK_HOME/ASSETS joined with compiled-in asset names or traversal-checked archive members |
| G702 G204 | ci/version-check/contract.go `cmd := exec.Command("tar", option, archive, member) // #nosec G204 G702 -- CI-only tool; no shell, fixed argv; archive/member are compiled-in asset names under VERSION_CHECK_ASSETS` | FALSE POSITIVE | `#nosec`: CI-only tool; no shell, fixed argv; archive/member are compiled-in asset names under VERSION_CHECK_ASSETS |
| G703 G304 | ci/version-check/contract.go `file, err := os.Open(archive) // #nosec G304 G703 -- CI-only tool; archive is VERSION_CHECK_ASSETS joined with a compiled-in asset name` | FALSE POSITIVE | `#nosec`: CI-only tool; archive is VERSION_CHECK_ASSETS joined with a compiled-in asset name |
| G702 G204 | ci/version-check/contract.go `command = exec.Command("xz", "-dc", archive) // #nosec G204 G702 -- CI-only tool; no shell, fixed argv; archive is a compiled-in asset name under VERSION_CHECK_ASSETS` | FALSE POSITIVE | `#nosec`: CI-only tool; no shell, fixed argv; archive is a compiled-in asset name under VERSION_CHECK_ASSETS |
| G703 | ci/version-check/contract.go `info, err := os.Lstat(path) // #nosec G703 -- name is rejected above if absolute, '..' or outside prefix; joined under VERSION_CHECK_HOME` | FALSE POSITIVE | `#nosec`: name is rejected above if absolute, '..' or outside prefix; joined under VERSION_CHECK_HOME |
| G703 | ci/version-check/contract.go `return filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error { // #nosec G703 -- directory is VERSION_CHECK_HOME joined with a fixed name (go/node)` | FALSE POSITIVE | `#nosec`: directory is VERSION_CHECK_HOME joined with a fixed name (go/node) |
| G703 G304 | cmd/audit-archive/main.go `b, err := os.ReadFile(path) // #nosec G304 G703 -- path comes from an operator-set *_FILE env var in the job spec, not request input` | FALSE POSITIVE | `#nosec`: path comes from an operator-set *_FILE env var in the job spec, not request input |
| G703 G304 | cmd/migrate/main.go `secret, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set MIGRATION_DATABASE_URL_FILE env var or a fixed default, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set MIGRATION_DATABASE_URL_FILE env var or a fixed default, not request input |
| G703 G304 | cmd/tool-gw/main.go `source, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_POLICY_FILE env var or a fixed default, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set TOOLGW_POLICY_FILE env var or a fixed default, not request input |
| G703 G304 | cmd/tool-gw/identity.go `raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set local issuer key file env var, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE env var (a public key file, accepted only in TOOLGW_ENVIRONMENT=local), read once at boot, not request input |
| G703 G304 | cmd/local-svid/main.go `f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set key file flag or env var, not request input` | FALSE POSITIVE | `#nosec`: local-only CLI; path is the operator-set --key-file flag or LOCAL_SVID_KEY_FILE env var, read bounded (64 KiB) at start, not request input |
| G703 G304 | cmd/demo-tools/main.go `f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set signing key file env var, not request input` | FALSE POSITIVE | `#nosec`: local demo mock; path is the operator-set DEMO_TOOLS_SIGNING_KEY_FILE env var, read bounded (64 KiB) at boot, not request input |
| G703 G304 | internal/exec/toolgw/credential_env.go `f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set NAME_FILE env var (a mounted secret), not request input` | FALSE POSITIVE | `#nosec`: path is an operator-set TOOLGW_*_FILE env var (a mounted secret), read bounded (64 KiB) at boot, not request input |
| G703 G304 | cmd/worker-temporal/config.go `b, err := os.ReadFile(path) // #nosec G304 G703 -- path comes from an operator-set *_FILE env var in the pod spec, not request input` | FALSE POSITIVE | `#nosec`: path comes from an operator-set *_FILE env var in the pod spec, not request input |
| G703 G304 | cmd/worker-temporal/config.go `raw, err := os.ReadFile(mapFile) // #nosec G304 G703 -- operator-set *_FILE path from the pod spec, not request input` | FALSE POSITIVE | `#nosec`: SPIRE_ENTRIES_TENANT_NAMESPACES_FILE is an operator-set *_FILE path from the pod spec, not request input |
| G101 | cmd/worker-temporal/config.go `defaultKubeTokenFile = "/var/run/agent-guard/kube-token/token"` | FALSE POSITIVE | `defaultKubeTokenFile` is the file path of the projected ServiceAccount token mount, not a credential |
| G101 | cmd/worker-temporal/config.go `automountTokenDir = "/var/run/secrets/kubernetes.io/"` | FALSE POSITIVE | `automountTokenDir` is the default automount directory the writer refuses, a path prefix, not a credential |
| G703 G304 | cmd/worker-temporal/governance.go `f, err := os.Open(path) // #nosec G304 G703 -- operator-set *_FILE path from the pod spec, not request input` | FALSE POSITIVE | `#nosec`: the governance `*_FILE` paths (token key, Valkey password, kill signing key, maker-checker cap) are operator-set pod-spec env vars, read bounded to 64 KiB, not request input |
| G304 | internal/modules/governance/spireentries/kubeclient.go `ca, err := os.ReadFile(caFile) // #nosec G304 -- operator-set path of the mounted kube-root-ca.crt ConfigMap, not request input` | FALSE POSITIVE | `#nosec`: operator-set path of the mounted kube-root-ca.crt ConfigMap, not request input |
| G304 | internal/modules/governance/spireentries/kubeclient.go `raw, err := os.ReadFile(c.tokenFile) // #nosec G304 -- operator-set path of the projected ServiceAccount token, not request input` | FALSE POSITIVE | `#nosec`: operator-set path of the projected ServiceAccount token, not request input |
| G115 | internal/exec/modelgw/extproc/codec.go `Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)}, // #nosec G115 -- status is an HTTP status written by the in-process Go handler (http.Status* constants) or notFound(); never request-derived` | FALSE POSITIVE | `#nosec`: status is an HTTP status written by the in-process Go handler (http.Status* constants) or notFound(); never request-derived |
| G101 | internal/exec/toolgw/approval_register.go `const ApprovalTokenHeader = "X-Ent-Hitl-Capability-Token" // #nosec G101 -- HTTP header name, not a credential` | FALSE POSITIVE | `#nosec`: HTTP header name, not a credential |
| G101 | internal/modules/governance/hitl/service.go `TokenHeader = "X-Ent-Hitl-Capability-Token" // #nosec G101 -- HTTP header name, not a credential` | FALSE POSITIVE | `#nosec`: HTTP header name, not a credential |
| G101 | internal/shared/identity/claims.go `const PassiveHeader = "X-AG-Passive" // #nosec G101 -- HTTP header name, not a credential` | FALSE POSITIVE | `#nosec`: HTTP header name, not a credential |
| G101 | internal/modules/governance/shadow/model.go `ReasonCredentialLikeContent = "credential_like_content" // #nosec G101 -- constant rejection-reason code, not a credential` | FALSE POSITIVE | `#nosec`: constant rejection-reason code, not a credential |
| G101 | ee/inventory/googleregistry/jwt.go `TokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- public OAuth endpoint URL, not a credential` | FALSE POSITIVE | `#nosec`: public OAuth endpoint URL, not a credential |
| G101 | cmd/control-api/main.go `adapter, err := oidc.New(oidc.Config{Issuer: cfg.oidcIssuer, ClientID: cfg.oidcClientID, SecretName: "oidc-client-secret", ExtraScopes: cfg.oidcExtraScopes}, // #nosec G101 -- SecretProvider key name, not a credential` | FALSE POSITIVE | `#nosec`: "oidc-client-secret" is the SecretProvider key name for the mounted OIDC client-secret file, not a credential |
| G101 | internal/shared/ssf/set.go `EventCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change" // #nosec G101 -- an event type URI, not a credential` | FALSE POSITIVE | `#nosec`: an event type URI, not a credential |
| G101 | internal/shared/ssf/set.go `EventCredentialCompromise = "https://schemas.openid.net/secevent/risc/event-type/credential-compromise" // #nosec G101 -- an event type URI, not a credential` | FALSE POSITIVE | `#nosec`: an event type URI, not a credential |
| G101 | internal/shared/ssf/set.go `var revoking = map[string]string{ // #nosec G101 -- event type URIs and their short names, not credentials` | FALSE POSITIVE | `#nosec`: event type URIs and their short names, not credentials |

### Lines with MEDIUM findings only

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G304 | cmd/control-api/config.go `f, err := os.Open(path) // #nosec G304 -- path is an operator-set CONTROL_API_*/OBJECT_STORE_*/PLATFORM_* file env var, or the key_file of the operator-set CONTROL_API_MODEL_GATEWAY_FILE (a model key file, re-read bounded on every model completion call, modelgw_compose.go), or (SCIM, per request) <CONTROL_API_SCIM_TOKENS_DIR>/<sha256 hex of the request bearer>, read only after the name matches ^scim/token/[0-9a-f]{64}$ (scim.go), or (SIEM export, per delivery) <CONTROL_API_SIEM_EXPORT_SECRET_DIR>/<tenant>.<name>, read only after the reference matches siemSecretRef (siem_export.go), so no request text becomes a path` | FALSE POSITIVE | `#nosec`: path comes from an operator-set CONTROL_API_*/OBJECT_STORE_*/PLATFORM_* file env var in the pod spec, read bounded at boot; a model key file named by the key_file of CONTROL_API_MODEL_GATEWAY_FILE is re-read bounded on every model completion call (fileSecrets.Get via gatewaySecrets, modelgw_compose.go); it is also read per SCIM request as `<CONTROL_API_SCIM_TOKENS_DIR>/<sha256 hex of the request bearer>`, which is safe because `scimTokenDir.Get` reads only names matching `^scim/token/[0-9a-f]{64}$` (a 64-hex digest, no separator or dot) under the operator-set directory; it is also read per SIEM export delivery as `<CONTROL_API_SIEM_EXPORT_SECRET_DIR>/<tenant>.<name>`, only after the stored reference matches `siemSecretRef` (siem_export.go), so no request text becomes a path |
| G304 G703 | cmd/agent-guard-hook/gateway.go `f, err := os.Open(path) // #nosec G304 G703 -- the operator's own setting, not event input` | FALSE POSITIVE | `#nosec`: path is AGENT_GUARD_AGENT_TOKEN_FILE, set by the operator who starts the agent, not event input; stat-checked as a regular file with mode 0600 or stricter before it is opened |
| G304 G703 | cmd/tool-gw/policy_versions.go `raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_POLICY_PUBLIC_KEY_FILE, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set TOOLGW_POLICY_PUBLIC_KEY_FILE env var, not request input |
| G304 G703 | cmd/tool-gw/verdicts.go `info, err := os.Stat(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_VERDICT_SIGNING_KEY_FILE or TOOLGW_VERDICT_PUBLIC_KEYRING_FILE, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set TOOLGW_VERDICT_SIGNING_KEY_FILE or TOOLGW_VERDICT_PUBLIC_KEYRING_FILE env var, not request input; `readVerdictFile` requires a regular file within a size limit |
| G304 G703 | cmd/tool-gw/verdicts.go `return os.ReadFile(path) // #nosec G304 G703 -- as above` | FALSE POSITIVE | `#nosec`: same path as the stat on line 100 (operator-set verdict key or keyring file env var), read only after the regular-file and size checks |
| G304 G703 | cmd/tool-gw/run_token.go `info, err := os.Stat(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_RUN_TOKEN_KEYRING_FILE, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set TOOLGW_RUN_TOKEN_KEYRING_FILE env var, not request input; `readRunKeyring` requires a regular file of at most 64 KiB |
| G304 G703 | cmd/tool-gw/run_token.go `return os.ReadFile(path) // #nosec G304 G703 -- the same operator-set TOOLGW_RUN_TOKEN_KEYRING_FILE, after the regular-file and size checks` | FALSE POSITIVE | `#nosec`: the same operator-set keyring path, read only after the regular-file and size checks |
| G304 | ci/version-check/contract.go `file, err := os.Open(path) // #nosec G304 -- CI-only tool; path is the --contract flag set by the CI job` | FALSE POSITIVE | `#nosec`: CI-only tool; path is the --contract flag set by the CI job |
| G304 | ci/version-check/contract.go `data, readErr := os.ReadFile(filepath.Join(root, path)) // #nosec G304 -- CI-only tool; path is a compiled-in materialization file under the repo root` | FALSE POSITIVE | `#nosec`: CI-only tool; path is a compiled-in materialization file under the repo root |
| G301 | ci/version-check/main.go `if err := os.MkdirAll(filepath.Dir(*reportPath), 0755); err != nil { // #nosec G301 -- CI-only tool; report directory holds published gate evidence, not secrets` | FALSE POSITIVE | `#nosec`: CI-only tool; report directory holds published gate evidence, not secrets |
| G306 | ci/version-check/main.go `if err := os.WriteFile(*reportPath, append(data, '\n'), 0644); err != nil { // #nosec G306 -- CI-only tool; the report is published gate evidence committed to git, not a secret` | FALSE POSITIVE | `#nosec`: CI-only tool; the report is published gate evidence committed to git, not a secret |
| G404 | internal/exec/hybrid/executor/report.go `d = d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // #nosec G404 -- retry jitter, not a secret` | FALSE POSITIVE | `#nosec`: bounded retry-backoff jitter uses math/rand/v2, not a credential or security-sensitive random value |
| G204 | ci/version-check/main.go `blob, err := exec.Command("git", "-C", root, "hash-object", "--no-filters", "--", name).Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell; name is a contract-listed repo path` | FALSE POSITIVE | `#nosec`: CI-only tool; fixed git argv, no shell; name is a contract-listed repo path |
| G204 | ci/version-check/main.go `listed, err := exec.Command("git", "-C", root, "ls-tree", "-r", commit, "--", name).Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell; commit is from git rev-parse HEAD` | FALSE POSITIVE | `#nosec`: CI-only tool; fixed git argv, no shell; commit is from git rev-parse HEAD |
| G204 | ci/version-check/main.go `commit, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell` | FALSE POSITIVE | `#nosec`: CI-only tool; fixed git argv, no shell |
| G204 | ci/version-check/main.go `output, err := exec.Command(binary, args...).CombinedOutput() // #nosec G204 -- CI-only tool; binary and args are the compiled-in version probes for pinned tools; no shell` | FALSE POSITIVE | `#nosec`: CI-only tool; binary and args are the compiled-in version probes for pinned tools; no shell |
| G204 | ci/version-check/main.go `command := exec.Command("docker", "buildx", "imagetools", "inspect", "--raw", ref) // #nosec G204 -- CI-only tool; fixed docker argv, no shell; ref is a contract image pin` | FALSE POSITIVE | `#nosec`: CI-only tool; fixed docker argv, no shell; ref is a contract image pin |
| G304 | cmd/control-api/cx_audit_register.go `dsn, err := os.ReadFile(path) // #nosec G304 -- path is the operator-set CONTROL_API_DATABASE_URL_FILE env var, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set CONTROL_API_DATABASE_URL_FILE env var, not request input |
| G304 | cmd/outbox-publisher/main.go `b, err := os.ReadFile(filepath.Join(s.dir, name)) // #nosec G304 -- name is one of the constants database-url/sink-token (checked above) under the configured secret dir` | FALSE POSITIVE | `#nosec`: name is one of the constants database-url/sink-token (checked above) under the configured secret dir |
| G304 | cmd/kafka-publisher/main.go `b, err := os.ReadFile(filepath.Join(s.dir, name)) // #nosec G304 -- name is one of the four constants in secretNames (checked above) under the configured secret dir` | FALSE POSITIVE | `#nosec`: name is one of the four constants in secretNames (checked above) under the configured secret dir |
| G304 | cmd/tool-gw/main.go `b, err := os.ReadFile(filepath.Join(s.dir, clean)) // #nosec G304 -- name is rejected if it contains '..' and is rooted-cleaned before joining under the configured secret dir` | FALSE POSITIVE | `#nosec`: name is rejected if it contains '..' and is rooted-cleaned before joining under the configured secret dir |
| G101 | cmd/tool-gw/gates.go `envSecretDir = "TOOLGW_SECRET_DIR" // #nosec G101 -- environment-variable name, not a credential` | FALSE POSITIVE | `#nosec`: `envSecretDir` is the name of the environment variable (TOOLGW_SECRET_DIR, a directory path), not a credential; the value is read at run time |
| G101 | cmd/tool-gw/gates.go `envHITLValkeyPassword = "TOOLGW_HITL_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential` | FALSE POSITIVE | `#nosec`: `envHITLValkeyPassword` is the name of the environment variable (TOOLGW_HITL_VALKEY_PASSWORD), not a credential; the value is read at run time |
| G101 | cmd/tool-gw/gates.go `envValkeyPassword = "TOOLGW_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential` | FALSE POSITIVE | `#nosec`: `envValkeyPassword` is the name of the environment variable (TOOLGW_VALKEY_PASSWORD), not a credential; the value is read at run time |
| G101 | cmd/tool-gw/gates.go `envRunTaintValkeyPassword = "TOOLGW_RUN_TAINT_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential` | FALSE POSITIVE | `#nosec`: `envRunTaintValkeyPassword` is the name of the environment variable (TOOLGW_RUN_TAINT_VALKEY_PASSWORD), not a credential; the value is read at run time |
| G101 | cmd/control-api/siem_export.go `envSIEMExportSecretDir   = "CONTROL_API_SIEM_EXPORT_SECRET_DIR" // #nosec G101 -- environment-variable name, not a credential` | FALSE POSITIVE | `#nosec`: `envSIEMExportSecretDir` is the name of the environment variable (CONTROL_API_SIEM_EXPORT_SECRET_DIR) naming the directory of mounted SIEM export secrets, not a credential; secrets are read per delivery under it |
| G402 | cmd/tool-gw/injection_mtls_test.go `Client: injectionHTTPClient(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, InsecureSkipVerify: true}), // #nosec G402 -- the test client skips server verification to prove the server's own client-certificate rule` | FALSE POSITIVE | `#nosec`: the test client skips server verification on purpose, to prove the classify server's own client-certificate rule rejects a client without a certificate; test code against a loopback httptest server, never shipped |
| G304 | internal/exec/temporal/plugin.go `f, err := os.Open(path) // #nosec G304 -- path is the operator-configured entitlements ConfigMap file, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-configured entitlements ConfigMap file, not request input |
| G304 | internal/exec/toolgw/bundle_register.go `f, err := os.Open(path) // #nosec G304 -- callers pass an absolute operator-configured key path or {clean abs dir}/{UUIDv7 tenant}[.{UUIDv7 bundle}].<fixed suffix>` | FALSE POSITIVE | `#nosec`: callers pass an absolute operator-configured key path or {clean abs dir}/{UUIDv7 tenant}[.{UUIDv7 bundle}].<fixed suffix> |
| G304 | internal/exec/toolgw/kill_register.go `pemBytes, err := os.ReadFile(keyFile) // #nosec G304 -- keyFile is an operator-set env var path, not request input` | FALSE POSITIVE | `#nosec`: keyFile is an operator-set env var path, not request input |
| G304 | internal/exec/toolgw/webhook/register.go `pem, err := os.ReadFile(path) // #nosec G304 -- path is the operator-set CA file env var, not request input` | FALSE POSITIVE | `#nosec`: path is the operator-set CA file env var, not request input |
| G304 | internal/shared/airgap/bundle.go `f, err := os.Open(path) // #nosec G304 -- every path component was Lstat-checked above (no symlinks, regular leaf) under the bundle root` | FALSE POSITIVE | `#nosec`: every path component was Lstat-checked above (no symlinks, regular leaf) under the bundle root |
| G710 | internal/shared/identity/http.go `http.Redirect(w, r, location, http.StatusFound) // #nosec G710 -- location is the configured IdP endpoint (OIDC discovery is same-origin-checked against the configured issuer; SAML SSOURL is config); protocol only selects oidc` | FALSE POSITIVE | `#nosec`: location is the configured IdP endpoint (OIDC discovery is same-origin-checked against the configured issuer; SAML SSOURL is config); protocol only selects oidc/saml; see TestLoginRedirectsOnlyToConfiguredIdP |
| G304 | internal/shared/kill/store.go `file, err := os.Open(path) // #nosec G304 G703 -- path is {clean absolute dir}/{UUIDv7-validated tenant}.json` | FALSE POSITIVE | `#nosec`: path is {clean absolute dir}/{UUIDv7-validated tenant}.json |
| G703 | internal/shared/kill/store.go `file, err := os.Open(path) // #nosec G304 G703 -- path is {clean absolute dir}/{UUIDv7-validated tenant}.json` | FALSE POSITIVE | Taint path traversal reported because the data-plane snapshot route passes the certificate-bound tenant to kill.Source.Fetch (gosec resolves the interface to FileStore). FileStore.path accepts only a UUIDv7-validated tenant under a clean absolute directory, so no request byte reaches the path (the line's `#nosec` names G304 and G703 for the same open) |
| G705 | internal/modules/governance/bundle/fetch.go `_, _ = w.Write(body) // #nosec G705 -- the integrity-checked stored object, served with an explicit non-HTML Content-Type and X-Content-Type-Options: nosniff to an mTLS machine client` | FALSE POSITIVE | `#nosec`: the data-plane fetch route writes an integrity-checked stored bundle artifact (manifest, signature or archive, each checked against its published row) with an explicit non-HTML Content-Type and X-Content-Type-Options: nosniff to an mTLS machine client; no request value is reflected |
| G304 | internal/shared/migrate/manifest.go `data, err := os.ReadFile(path) // #nosec G304 -- path is the in-repo migrations manifest chosen by the caller, not request input` | FALSE POSITIVE | `#nosec`: path is the in-repo migrations manifest chosen by the caller, not request input |
| G304 | internal/shared/valkey/config.go `f, err := os.Open(path) // #nosec G304 -- operator-set *_VALKEY_TLS_CA_FILE path from the pod spec, not request input` | FALSE POSITIVE | `#nosec`: operator-set *_VALKEY_TLS_CA_FILE path from the pod spec, not request input (loadRoots: absolute path checked, read bounded to 1 MiB) |
| G204 | tools/importcheck/main.go `command := exec.Command("go", args...) // #nosec G204 -- dev/CI tool; fixed` | FALSE POSITIVE | `#nosec`: dev/CI tool; fixed `go list` argv with the caller's package patterns, no shell |
| G304 | tools/importcheck/main.go `source, err := os.ReadFile(path) // #nosec G304 -- dev/CI tool; path is a source file that` | FALSE POSITIVE | `#nosec`: dev/CI tool; path is a source file that `go list` reported for a package |

Extra proof for one of the MEDIUM rows:
- **G710, `identity/http.go`:** `TestLoginRedirectsOnlyToConfiguredIdP` covers the redirect, and
  it fails against a mutant that honours `?next=`. The OIDC `authorization_endpoint` must be
  same-origin with the configured issuer, and SAML uses the configured `SSOURL`.

## More false positives suppressed in source

These rows, too, anchor on a line-level `// #nosec <rules> -- <reason>`.

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G101 | internal/modules/governance/hybrid/model.go `CursorKeySecret = "agp/hybrid/cursor-key" // #nosec G101 -- SecretProvider key name, not a credential` | FALSE POSITIVE | `#nosec`: SecretProvider key name (agp/hybrid/cursor-key) for the work-pull cursor HMAC key, not a credential |
| G124 | cmd/control-api/identity.go `http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: name == sessionCookie, SameSite: http.SameSiteLaxMode}) // #nosec G124 -- an empty, expiring deletion cookie; ag_csrf is the double-submit token identity sets without HttpOnly` | FALSE POSITIVE | `#nosec`: the login gate's refusal expires both session cookies with an empty value and Max-Age -1 (nothing is exposed); `ag_session` keeps HttpOnly and `ag_csrf` matches the double-submit attributes identity sets |
| G704 | internal/exec/toolgw/injection_client.go `return c.Client.Do(req) // #nosec G704 -- URL is operator configuration (TOOLGW_INJECTION_MODEL), never request input` | FALSE POSITIVE | `#nosec`: the injection classifier client posts to the URL taken from the operator-set TOOLGW_INJECTION_MODEL env var (cmd/tool-gw/injection_model.go, parsed at boot), never from request input; the request body is the text to classify, not a destination |
| G101 | cmd/control-api/modelgw_compose.go `mockSecretName = "modelgw/mock/key" // #nosec G101 -- SecretProvider key name; it resolves to the fixed non-credential bytes "mock"` | FALSE POSITIVE | `#nosec`: "modelgw/mock/key" is the SecretProvider key name of the local-only mock model, which resolves to the fixed non-credential bytes "mock"; no credential is in source |

## Real findings, fixed

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G114 | cmd/control-api/main.go `// CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID its key id (default sha256- + 32 hex of the SPKI DER)` | REAL, fixed | The public listener had no timeouts. `newServer` now sets `serverReadHeaderTimeout` 5s, `serverReadTimeout` 30s, `serverWriteTimeout` 30s and `serverIdleTimeout` 120s. Test: `TestServerTimeoutsAreSet`. Baseline location: :50 |

## Accepted as intended (reviewed 2026-10-01)

These are still reported by gosec. They pass the floor only through these rows; there is no `#nosec`.

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G124 | internal/shared/identity/http.go `http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: session.CSRF, Path: "/", MaxAge: maxAge, Secure: true, SameSite: http.SameSiteLaxMode})` | ACCEPTED (intended) | The `ag_csrf` cookie omits HttpOnly on purpose. It is the double-submit CSRF token: the UI reads it and echoes it in `X-CSRF-Token`, which `logout` checks. It is Secure and SameSite=Lax, and the session cookie `ag_session` is HttpOnly |
| G124 | internal/shared/identity/http.go `http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: name == sessionCookie, SameSite: http.SameSiteLaxMode})` | ACCEPTED (intended) | `clearCookie` expires both cookies with the same attributes they were set with. HttpOnly applies only to the session cookie, and the CSRF cookie is double-submit, as above |
| G302 | internal/shared/kill/store.go `err = os.Chmod(name, 0o640)` | ACCEPTED (intended) | The kill-state fallback file holds a signed `KillSnapshotV1`, not a secret; readers verify its signature. 0640 gives owner write and group read (for gateway readers sharing the fallback volume) and no world access. It is written by temp file, fsync and rename under a clean absolute dir |

## LOW findings (reported, not failing)

Each may be fixed, or have `untriaged` replaced with a verdict and reason.

| rule | file and anchor | verdict | reason |
|---|---|---|---|
| G103 | gen/go/platform/v1/envelope.pb.go `file_platform_v1_envelope_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_platform_v1_envelope_proto_rawDesc), len(file_platform_v1_envelope_proto_rawDesc)))` | untriaged | LOW: reported, not failing |
| G103 | gen/go/platform/v1/envelope.pb.go `RawDescriptor: unsafe.Slice(unsafe.StringData(file_platform_v1_envelope_proto_rawDesc), len(file_platform_v1_envelope_proto_rawDesc)),` | untriaged | LOW: reported, not failing |
| G103 | gen/go/platform/v1/error.pb.go `file_platform_v1_error_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_platform_v1_error_proto_rawDesc), len(file_platform_v1_error_proto_rawDesc)))` | untriaged | LOW: reported, not failing |
| G103 | gen/go/platform/v1/error.pb.go `RawDescriptor: unsafe.Slice(unsafe.StringData(file_platform_v1_error_proto_rawDesc), len(file_platform_v1_error_proto_rawDesc)),` | untriaged | LOW: reported, not failing |
| G103 | gen/go/platform/v1/event.pb.go `file_platform_v1_event_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_platform_v1_event_proto_rawDesc), len(file_platform_v1_event_proto_rawDesc)))` | untriaged | LOW: reported, not failing |
| G103 | gen/go/platform/v1/event.pb.go `RawDescriptor: unsafe.Slice(unsafe.StringData(file_platform_v1_event_proto_rawDesc), len(file_platform_v1_event_proto_rawDesc)),` | untriaged | LOW: reported, not failing |
| G104 | internal/modules/governance/marketplace/service.go `func (t *sqlTx) listingsInState(state string) ([]Listing, error) {` | untriaged | LOW: reported, not failing |
| G104 | internal/modules/governance/marketplace/service.go `var items []Listing` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/migrate/runner.go `conn.Close()` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/migrate/runner.go `conn.Close()` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/migrate/runner.go `conn.Close()` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/migrate/runner.go `conn.Close()` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/storage/object/replicate.go `response.Body.Close()` | untriaged | LOW: reported, not failing |
| G104 | internal/shared/wim/fakeissuer.go `bundle.AddJWTAuthority(f.keyID, &f.key.PublicKey)` | untriaged | LOW: reported, not failing |
