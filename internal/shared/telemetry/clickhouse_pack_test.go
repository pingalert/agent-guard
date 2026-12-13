package telemetry

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// the optional obs.clickhouse pack is collector configuration.
// Pack off (the default) names no clickhouse exporter anywhere and desires no ClickHouse
// workload or Compose service; pack on exports to the pinned ClickHouse; nothing in Go ever
// reads from ClickHouse (Postgres remains the source of truth for qualification).

const (
	chRepoRoot            = "../../.."
	chPackOffCollector    = chRepoRoot + "/deploy/local/otel-collector.yaml"
	chPackOnCollector     = chRepoRoot + "/deploy/local/otel-collector-clickhouse.yaml"
	chCompose             = chRepoRoot + "/deploy/local/docker-compose.yml"
	chFragment            = chRepoRoot + "/deploy/helm/platform/values-fragments/clickhouse.yaml"
	chImagesLock          = chRepoRoot + "/deploy/images.lock"
	chLockName            = "ClickHouse"
	chCollectorLockName   = "OTel Collector Contrib"
	chComposeProfile      = "clickhouse"
	chComposeServer       = "clickhouse"
	chComposeCollector    = "otel-collector"
	chPackOnCollectorFile = "otel-collector-clickhouse.yaml"
	chComposeUser         = "otel"
	// The only admitted password forms: Compose takes it from the operator's shell with an empty
	// default, the collector config from its container environment. Anything else is a literal.
	chComposePasswordRef  = "${LOCAL_CLICKHOUSE_PASSWORD:-}"
	chExporterPasswordRef = "${env:CLICKHOUSE_PASSWORD}"
	chExporterEndpoint    = "tcp://clickhouse:9000?dial_timeout=10s"
	chPackOnMount         = "./otel-collector-clickhouse.yaml:/etc/otel/otel-collector-clickhouse.yaml:ro"
	chPackOnCommand       = "--config=/etc/otel/otel-collector-clickhouse.yaml"
	chHelmServerTemplate  = chRepoRoot + "/deploy/helm/platform/templates/clickhouse.yaml"
	chHelmCollector       = chRepoRoot + "/deploy/helm/platform/templates/otel-collector.yaml"
	// Words of the Compose header comment of the ClickHouse region; they occur once in the file.
	chRegionHeader = "opt-in ClickHouse"
	// the ClickHouse service refuses to start without a password. The wrapper runs
	// before the image entrypoint; `$$` is Compose's escape for a literal `$`.
	chStartGuard = `if [ -z "$${CLICKHOUSE_PASSWORD:-}" ]; then
  echo "clickhouse: LOCAL_CLICKHOUSE_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile clickhouse" >&2
  exit 64
fi
exec /entrypoint.sh
`
	// The healthcheck fails on an empty password, so the collector (which waits for a healthy
	// ClickHouse) never starts a passwordless export.
	chHealthcheck = `[ -n "$$CLICKHOUSE_PASSWORD" ] && clickhouse-client --user "$$CLICKHOUSE_USER" --password "$$CLICKHOUSE_PASSWORD" --query 'SELECT 1'`
)

// credential tests are allowlists. chCredentialWord marks a line that mentions a
// credential; in every file below such a line must equal one of the enumerated lines exactly.
// Anything else, in any spelling, fails.
var chCredentialWord = regexp.MustCompile(`(?i)passw|pwd|secret|token|credential|bearer|auth|private[_-]?key|api[_-]?key|access[_-]?key|key[_-]?(file|pem)`)

var chComposeCredentialLines = []string{
	"  # only ClickHouse user is `otel`, and it always has a password: LOCAL_CLICKHOUSE_PASSWORD is",
	"  # Postgres and Valkey passwords into the gitignored deploy/local/.env and passes it to Compose,",
	"  # that shell. No default password is ever written here. Unset or",
	"  # variable, and never serves a passwordless user. The collector image has no shell to wrap, so",
	"  # healthcheck fails on an empty password. The check is in the start command, not in a",
	"      CLICKHOUSE_PASSWORD: ${LOCAL_CLICKHOUSE_PASSWORD:-}",
	`        if [ -z "$${CLICKHOUSE_PASSWORD:-}" ]; then`,
	`          echo "clickhouse: LOCAL_CLICKHOUSE_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile clickhouse" >&2`,
	`      test: ["CMD-SHELL", "[ -n \"$$CLICKHOUSE_PASSWORD\" ] && clickhouse-client --user \"$$CLICKHOUSE_USER\" --password \"$$CLICKHOUSE_PASSWORD\" --query 'SELECT 1'"]`,
}

var chPackOnCredentialLines = []string{
	"    password: ${env:CLICKHOUSE_PASSWORD}",
}

// The values fragment carries no credential setting (closed key set above); its only credential
// lines are the comment naming obs.clickhouse.passwordSecretName (small-fixes batch).
var chFragmentCredentialLines = []string{
	"# Turning the pack on also needs obs.clickhouse.passwordSecretName: the name of an existing Secret",
	"# whose key `password` holds the ClickHouse password. The in-chart server and the",
	"# collector's exporter both read it; there is no default and the chart never creates the Secret.",
}

// small-fixes batch: the in-chart server's password comes only from the existing
// Secret named by obs.clickhouse.passwordSecretName, and its start command refuses an empty one;
// the collector reads the same Secret into its environment. Every credential line is listed.
var chHelmServerCredentialLines = []string{
	"The one user always has a password. It comes only from the",
	"existing Secret named by obs.clickhouse.passwordSecretName (key `password`; no literal, no",
	"{{- $chSecret := \"\" -}}",
	"{{- $chSecret = get $ch \"passwordSecretName\" | default \"\" -}}",
	"{{- if not (kindIs \"string\" $chSecret) }}",
	"{{- fail \"values-fragments/clickhouse.yaml: obs.clickhouse.passwordSecretName must be a string\" }}",
	"{{- if or (gt (len $chSecret) 253) (not (regexMatch `^[a-z0-9]([-a-z0-9]*[a-z0-9])?$` $chSecret)) }}",
	"{{- fail \"obs.clickhouse.passwordSecretName must name an existing Secret (key password) when obs.clickhouse.enabled; there is no default\" }}",
	"      automountServiceAccountToken: false",
	"          # The image entrypoint creates this single network-reachable user with the Secret's",
	"          # password in users.d, so that directory is writable while the root filesystem stays",
	"          # read-only. The wrapper refuses an empty password before the entrypoint runs.",
	"            - name: CLICKHOUSE_PASSWORD",
	"                secretKeyRef:",
	"                  name: {{ $chSecret | quote }}",
	"                  key: password",
	"              if [ -z \"${CLICKHOUSE_PASSWORD:-}\" ]; then",
	"                echo \"clickhouse: CLICKHOUSE_PASSWORD is empty; set key password of the Secret named by obs.clickhouse.passwordSecretName\" >&2",
}

var chHelmCollectorCredentialLines = []string{
	"fragment file is authoritative). Pack off (the default, or an absent fragment) renders exactly",
	"Pack on also requires obs.clickhouse.passwordSecretName, an",
	"existing Secret (key `password`; no literal, no default, never created by the chart). The exporter",
	"takes the password from the collector's environment, filled from that Secret only.",
	"{{- $chSecret := \"\" -}}",
	"{{- $chSecret = get $ch \"passwordSecretName\" | default \"\" -}}",
	"{{- if not (kindIs \"string\" $chSecret) }}",
	"{{- fail \"values-fragments/clickhouse.yaml: obs.clickhouse.passwordSecretName must be a string\" }}",
	"{{- if or (gt (len $chSecret) 253) (not (regexMatch `^[a-z0-9]([-a-z0-9]*[a-z0-9])?$` $chSecret)) }}",
	"{{- fail \"obs.clickhouse.passwordSecretName must name an existing Secret (key password) when obs.clickhouse.enabled; there is no default\" }}",
	"        password: ${env:CLICKHOUSE_PASSWORD}",
	"      automountServiceAccountToken: false",
	"            - name: CLICKHOUSE_PASSWORD",
	"                secretKeyRef:",
	"                  name: {{ $chSecret | quote }}",
	"                  key: password",
}

// The same allowlist on the parsed documents, so no quoting, escape, anchor or flow form hides a
// credential from the line scan: every mapping key and every string value that mentions a
// credential must sit at one of these paths (their exact values are asserted separately).
var (
	chComposeServerCredentialPaths = []string{
		"key environment.CLICKHOUSE_PASSWORD", "value environment.CLICKHOUSE_PASSWORD", "value entrypoint[2]", "value healthcheck.test[1]",
	}
	chComposeCollectorCredentialPaths = []string{"key environment.CLICKHOUSE_PASSWORD", "value environment.CLICKHOUSE_PASSWORD"}
	chPackOnCredentialPaths           = []string{"key exporters.clickhouse.password", "value exporters.clickhouse.password"}
	chFragmentCredentialPaths         = []string{}
)

// chCredentialPaths walks a parsed YAML node and returns, sorted, "key <path>" for every mapping
// key and "value <path>" for every string scalar that mentions a credential.
func chCredentialPaths(node any, path string, out *[]string) {
	join := func(k string) string {
		if path == "" {
			return k
		}
		return path + "." + k
	}
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if chCredentialWord.MatchString(k) {
				*out = append(*out, "key "+join(k))
			}
			chCredentialPaths(child, join(k), out)
		}
	case []any:
		for i, child := range v {
			chCredentialPaths(child, path+"["+strconv.Itoa(i)+"]", out)
		}
	case string:
		if chCredentialWord.MatchString(v) {
			*out = append(*out, "value "+path)
		}
	}
}

// chAssertCredentialPaths fails unless the credential-mentioning keys and values of node are
// exactly want. Values are never printed, only their paths.
func chAssertCredentialPaths(t *testing.T, where string, node any, want []string) {
	t.Helper()
	got := []string{}
	chCredentialPaths(node, "", &got)
	sort.Strings(got)
	want = append([]string{}, want...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s mentions a credential at %v, want exactly %v", where, got, want)
	}
}

// chAssertCredentialLines fails for every line of text that mentions a credential and is not
// one of allowed (exact, whole-line match). The offending text is never printed.
func chAssertCredentialLines(t *testing.T, where, text string, allowed []string) {
	t.Helper()
	ok := map[string]bool{}
	for _, line := range allowed {
		ok[line] = true
	}
	for i, line := range strings.Split(text, "\n") {
		if chCredentialWord.MatchString(line) && !ok[line] {
			t.Errorf("%s line %d mentions a credential and is not an allowlisted line", where, i+1)
		}
	}
}

// chComposeRegion returns the raw text of this change's part of the Compose file: its header
// comment and the clickhouse and otel-collector service blocks, up to the top-level networks key.
func chComposeRegion(t *testing.T) string {
	t.Helper()
	raw := string(mustRead(t, chCompose))
	// The header comment is found by its words, which a public export keeps as they are.
	start, end := -1, strings.Index(raw, "\nnetworks:\n")
	if strings.Count(raw, chRegionHeader) == 1 {
		start = strings.LastIndex(raw[:strings.Index(raw, chRegionHeader)], "\n") + 1
	}
	if start < 0 || end < start || !strings.HasPrefix(raw[start:], "  #") {
		t.Fatalf("%s: the pack region (header comment to the top-level networks key) was not found", chCompose)
	}
	region := raw[start:end]
	for _, want := range []string{"\n  " + chComposeServer + ":\n", "\n  " + chComposeCollector + ":\n"} {
		if strings.Count(raw, want) != 1 || !strings.Contains(region, want) {
			t.Fatalf("%s: service block %q is not exactly once inside the pack region", chCompose, strings.TrimSpace(want))
		}
	}
	return region
}

func chKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// chAssertKeys fails unless m has exactly the keys in want (a closed set: no unknown key).
func chAssertKeys(t *testing.T, where string, m map[string]any, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := chKeys(m); !reflect.DeepEqual(got, want) {
		t.Fatalf("%s keys = %v, want exactly %v", where, got, want)
	}
}

func chReadYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func chMap(t *testing.T, node any, where string) map[string]any {
	t.Helper()
	m, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("%s is not a mapping (%T)", where, node)
	}
	return m
}

func chStrings(t *testing.T, node any, where string) []string {
	t.Helper()
	list, ok := node.([]any)
	if !ok {
		t.Fatalf("%s is not a list (%T)", where, node)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("%s holds a non-string %T", where, item)
		}
		out = append(out, s)
	}
	return out
}

func chContains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// chPipelineExporters returns the exporter list of every service pipeline.
func chPipelineExporters(t *testing.T, cfg map[string]any, where string) map[string][]string {
	t.Helper()
	pipelines := chMap(t, chMap(t, cfg["service"], where+" service")["pipelines"], where+" pipelines")
	out := map[string][]string{}
	for name, p := range pipelines {
		out[name] = chStrings(t, chMap(t, p, where+" pipeline "+name)["exporters"], where+" pipeline "+name+" exporters")
	}
	if len(out) == 0 {
		t.Fatalf("%s declares no pipelines", where)
	}
	return out
}

// chLockImages parses deploy/images.lock rows (name, then the reference as the last field).
func chLockImages(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(chImagesLock)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndex(line, " ")
		if i < 1 {
			t.Fatalf("malformed images.lock row %q", line)
		}
		out[line[:i]] = line[i+1:]
	}
	return out
}

func TestClickHousePackOffRendersNoExporter(t *testing.T) {
	// F1: the pack-off local collector config names no clickhouse exporter in any pipeline.
	off := chReadYAML(t, chPackOffCollector)
	if _, present := chMap(t, off["exporters"], "pack-off exporters")["clickhouse"]; present {
		t.Fatalf("%s declares a clickhouse exporter with the pack off", chPackOffCollector)
	}
	for name, exporters := range chPipelineExporters(t, off, "pack-off") {
		if chContains(exporters, "clickhouse") {
			t.Fatalf("pack-off pipeline %s exports to clickhouse: %v", name, exporters)
		}
	}
	if strings.Contains(strings.ToLower(string(mustRead(t, chPackOffCollector))), "clickhouse") {
		t.Fatalf("%s mentions clickhouse with the pack off", chPackOffCollector)
	}
	// F1: the shipped chart fragment keeps the pack and the in-chart server off.
	frag := chReadYAML(t, chFragment)
	ch := chMap(t, chMap(t, frag["obs"], "fragment obs")["clickhouse"], "fragment obs.clickhouse")
	if enabled, ok := ch["enabled"].(bool); !ok || enabled {
		t.Fatalf("fragment obs.clickhouse.enabled = %#v, want false", ch["enabled"])
	}
	if enabled, ok := chMap(t, ch["server"], "fragment server")["enabled"].(bool); !ok || enabled {
		t.Fatalf("fragment obs.clickhouse.server.enabled = %#v, want false", chMap(t, ch["server"], "fragment server")["enabled"])
	}
	// the shipped fragment is a closed set with exact values, so no key or value (a
	// password key, userinfo in the external host) can carry a credential. Values are not printed.
	chAssertKeys(t, "fragment", frag, "obs")
	chAssertKeys(t, "fragment obs", chMap(t, frag["obs"], "fragment obs"), "clickhouse")
	chAssertKeys(t, "fragment obs.clickhouse", ch, "enabled", "username", "server", "external")
	chAssertKeys(t, "fragment obs.clickhouse.server", chMap(t, ch["server"], "fragment server"), "enabled", "image")
	external := chMap(t, ch["external"], "fragment external")
	chAssertKeys(t, "fragment obs.clickhouse.external", external, "host", "port")
	if host, ok := external["host"].(string); !ok || host != "" {
		t.Fatal("fragment obs.clickhouse.external.host is not the empty string")
	}
	if port, ok := external["port"].(int); !ok || port != 9000 {
		t.Fatalf("fragment obs.clickhouse.external.port = %#v, want 9000", external["port"])
	}
	if user, ok := ch["username"].(string); !ok || user != chComposeUser {
		t.Fatalf("fragment obs.clickhouse.username is not %s", chComposeUser)
	}
	if image, ok := chMap(t, ch["server"], "fragment server")["image"].(string); !ok || image == "" || image != chLockImages(t)[chLockName] {
		t.Fatal("fragment obs.clickhouse.server.image is not the images.lock ClickHouse reference")
	}
	// F1: without --profile clickhouse neither Compose service exists, and no default service
	// depends on them.
	services := chMap(t, chReadYAML(t, chCompose)["services"], "compose services")
	for _, name := range []string{chComposeServer, chComposeCollector} {
		svc := chMap(t, services[name], "compose service "+name)
		if got := chStrings(t, svc["profiles"], name+" profiles"); len(got) != 1 || got[0] != chComposeProfile {
			t.Fatalf("compose service %s profiles = %v, want [%s]", name, got, chComposeProfile)
		}
	}
	for name, raw := range services {
		svc := chMap(t, raw, "compose service "+name)
		if _, hasProfile := svc["profiles"]; hasProfile {
			continue
		}
		if deps, ok := svc["depends_on"].(map[string]any); ok {
			for _, dep := range []string{chComposeServer, chComposeCollector} {
				if _, bad := deps[dep]; bad {
					t.Fatalf("default compose service %s depends on profile service %s", name, dep)
				}
			}
		}
	}
}

func TestClickHousePackOnCollectorConfig(t *testing.T) {
	// F8/F14 (local): the pack-on collector config exports traces and metrics to the Compose
	// clickhouse service and nowhere else.
	on := chReadYAML(t, chPackOnCollector)
	// closed sets. No section, exporter or exporter key beyond the ones below exists, so
	// nothing (connection_params, an auth extension, a second exporter) can carry a credential.
	chAssertKeys(t, "pack-on config", on, "receivers", "processors", "exporters", "service")
	chAssertKeys(t, "pack-on service", chMap(t, on["service"], "pack-on service"), "pipelines")
	exporters := chMap(t, on["exporters"], "pack-on exporters")
	chAssertKeys(t, "pack-on exporters", exporters, "clickhouse")
	ch := chMap(t, exporters["clickhouse"], "pack-on clickhouse exporter")
	chAssertKeys(t, "pack-on clickhouse exporter", ch, "endpoint", "username", "password", "database", "create_schema", "ttl",
		"timeout", "sending_queue", "retry_on_failure")
	chAssertKeys(t, "pack-on clickhouse sending_queue", chMap(t, ch["sending_queue"], "sending_queue"), "enabled", "queue_size")
	chAssertKeys(t, "pack-on clickhouse retry_on_failure", chMap(t, ch["retry_on_failure"], "retry_on_failure"), "enabled", "max_elapsed_time")
	// The endpoint is one exact string: no userinfo, no credential query parameter (never printed).
	if endpoint, _ := ch["endpoint"].(string); endpoint != chExporterEndpoint {
		t.Fatalf("clickhouse exporter endpoint is not exactly %s", chExporterEndpoint)
	}
	if db, _ := ch["database"].(string); db != "otel" {
		t.Fatalf("clickhouse exporter database = %q, want otel", db)
	}
	// The exporter authenticates as the profile's single user and takes its password only from
	// the collector's environment; a literal password in this committed file fails (the value
	// is never printed).
	if user, _ := ch["username"].(string); user != chComposeUser {
		t.Fatalf("clickhouse exporter username = %q, want %s", user, chComposeUser)
	}
	if pw, ok := ch["password"].(string); !ok || pw != chExporterPasswordRef {
		t.Fatalf("clickhouse exporter password is not exactly the environment reference %s", chExporterPasswordRef)
	}
	if create, ok := ch["create_schema"].(bool); !ok || !create {
		t.Fatalf("clickhouse exporter create_schema = %#v, want true", ch["create_schema"])
	}
	pipelines := chPipelineExporters(t, on, "pack-on")
	for _, name := range []string{"traces", "metrics"} {
		if !chContains(pipelines[name], "clickhouse") {
			t.Fatalf("pack-on pipeline %s does not export to clickhouse: %v", name, pipelines[name])
		}
	}
	for name, list := range pipelines {
		for _, exporter := range list {
			if exporter != "clickhouse" {
				t.Fatalf("pack-on pipeline %s exports to %s; the local profile is analytics only", name, exporter)
			}
		}
	}
	otlp := chMap(t, chMap(t, chMap(t, chMap(t, on["receivers"], "receivers")["otlp"], "otlp")["protocols"], "protocols")["http"], "http")
	if ep, _ := otlp["endpoint"].(string); ep != "0.0.0.0:4318" {
		t.Fatalf("pack-on otlp http endpoint = %q, want 0.0.0.0:4318", ep)
	}
	// every credential-mentioning line of the collector configuration, the values
	// fragment and the chart templates of this pack is one of an exact allowlist.
	chAssertCredentialPaths(t, chPackOnCollector, on, chPackOnCredentialPaths)
	chAssertCredentialPaths(t, chPackOffCollector, chReadYAML(t, chPackOffCollector), nil)
	chAssertCredentialPaths(t, chFragment, chReadYAML(t, chFragment), chFragmentCredentialPaths)
	chAssertCredentialLines(t, chPackOnCollector, string(mustRead(t, chPackOnCollector)), chPackOnCredentialLines)
	chAssertCredentialLines(t, chPackOffCollector, string(mustRead(t, chPackOffCollector)), nil)
	chAssertCredentialLines(t, chFragment, string(mustRead(t, chFragment)), chFragmentCredentialLines)
	chAssertCredentialLines(t, chHelmServerTemplate, string(mustRead(t, chHelmServerTemplate)), chHelmServerCredentialLines)
	chAssertCredentialLines(t, chHelmCollector, string(mustRead(t, chHelmCollector)), chHelmCollectorCredentialLines)
}

func TestClickHousePackComposeProfile(t *testing.T) {
	// F13: both profile services run the locked images; the collector mounts the pack-on
	// config and waits for a healthy ClickHouse; ClickHouse publishes no host port.
	lock := chLockImages(t)
	services := chMap(t, chReadYAML(t, chCompose)["services"], "compose services")
	server := chMap(t, services[chComposeServer], "compose clickhouse")
	collector := chMap(t, services[chComposeCollector], "compose otel-collector")
	if lock[chLockName] == "" || server["image"] != lock[chLockName] {
		t.Fatalf("compose clickhouse image %v != images.lock %q", server["image"], lock[chLockName])
	}
	if lock[chCollectorLockName] == "" || collector["image"] != lock[chCollectorLockName] {
		t.Fatalf("compose otel-collector image %v != images.lock %q", collector["image"], lock[chCollectorLockName])
	}
	// both service definitions are closed sets of keys, so no env_file, secrets, command or
	// other setting that could carry a credential exists beyond the ones compared below.
	chAssertKeys(t, "compose clickhouse", server, "profiles", "image", "user", "read_only", "tmpfs", "environment", "entrypoint",
		"healthcheck", "networks")
	chAssertKeys(t, "compose otel-collector", collector, "profiles", "image", "command", "environment", "volumes", "ports",
		"depends_on", "networks")
	if _, published := server["ports"]; published {
		t.Fatal("compose clickhouse publishes a host port; it must stay on the internal network")
	}
	if nets := chStrings(t, server["networks"], "clickhouse networks"); len(nets) != 1 || nets[0] != "local" {
		t.Fatalf("compose clickhouse networks = %v, want [local]", nets)
	}
	// The profile's only ClickHouse user is otel, and both services take its password from the
	// operator's shell with an empty default; a literal default password fails (the value is
	// never printed).
	if user, _ := chMap(t, server["environment"], "compose clickhouse environment")["CLICKHOUSE_USER"].(string); user != chComposeUser {
		t.Fatalf("compose clickhouse CLICKHOUSE_USER = %q, want %s", user, chComposeUser)
	}
	chAssertKeys(t, "compose clickhouse environment", chMap(t, server["environment"], "compose clickhouse environment"),
		"CLICKHOUSE_USER", "CLICKHOUSE_PASSWORD")
	chAssertKeys(t, "compose otel-collector environment", chMap(t, collector["environment"], "compose otel-collector environment"),
		"CLICKHOUSE_PASSWORD")
	for _, name := range []string{chComposeServer, chComposeCollector} {
		env := chMap(t, chMap(t, services[name], "compose "+name)["environment"], "compose "+name+" environment")
		if pw, ok := env["CLICKHOUSE_PASSWORD"].(string); !ok || pw != chComposePasswordRef {
			t.Fatalf("compose %s CLICKHOUSE_PASSWORD is not exactly %s", name, chComposePasswordRef)
		}
	}
	// the service's own start command refuses an unset or empty password (exit 64,
	// naming the variable) before the image entrypoint runs. Exact comparison: a weakened or
	// removed guard, or any other start command, fails (the value is never printed).
	if got := chStrings(t, server["entrypoint"], "compose clickhouse entrypoint"); !reflect.DeepEqual(got, []string{"/bin/sh", "-c", chStartGuard}) {
		t.Fatal("compose clickhouse entrypoint is not exactly the fail-closed password guard followed by exec /entrypoint.sh")
	}
	// The healthcheck is one exact command: it fails on an empty password and passes credentials
	// only from the container environment (a literal --password fails; never printed).
	health := chMap(t, server["healthcheck"], "compose clickhouse healthcheck")
	chAssertKeys(t, "compose clickhouse healthcheck", health, "test", "interval", "timeout", "retries")
	if got := chStrings(t, health["test"], "compose clickhouse healthcheck test"); !reflect.DeepEqual(got, []string{"CMD-SHELL", chHealthcheck}) {
		t.Fatal("compose clickhouse healthcheck test is not exactly the credentialed, non-empty-password SELECT 1")
	}
	// The collector loads exactly the pack-on config (no --set override), mounts exactly that
	// file read-only and starts only after a healthy ClickHouse.
	if got := chStrings(t, collector["command"], "collector command"); !reflect.DeepEqual(got, []string{chPackOnCommand}) {
		t.Fatalf("compose otel-collector command is not exactly [%s]", chPackOnCommand)
	}
	if got := chStrings(t, collector["volumes"], "collector volumes"); !reflect.DeepEqual(got, []string{chPackOnMount}) {
		t.Fatalf("compose otel-collector volumes are not exactly [%s]", chPackOnMount)
	}
	deps := chMap(t, collector["depends_on"], "collector depends_on")
	chAssertKeys(t, "compose otel-collector depends_on", deps, chComposeServer)
	dep := chMap(t, deps[chComposeServer], "depends_on clickhouse")
	chAssertKeys(t, "compose otel-collector depends_on clickhouse", dep, "condition")
	if cond, _ := dep["condition"].(string); cond != "service_healthy" {
		t.Fatalf("compose otel-collector must depend on a healthy clickhouse, got %q", cond)
	}
	// every credential-mentioning key, value and line of this change's Compose services
	// and region is allowlisted.
	chAssertCredentialPaths(t, "compose clickhouse", server, chComposeServerCredentialPaths)
	chAssertCredentialPaths(t, "compose otel-collector", collector, chComposeCollectorCredentialPaths)
	chAssertCredentialLines(t, chCompose+" (pack region)", chComposeRegion(t), chComposeCredentialLines)
	// Compose merges these files into the stack without being asked; none may exist next to the
	// Compose file, or a credential could be set outside the region checked above.
	for _, name := range []string{"docker-compose.override.yml", "docker-compose.override.yaml", "compose.override.yml",
		"compose.override.yaml", "compose.yml", "compose.yaml"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(chCompose), name)); err == nil {
			t.Fatalf("%s exists next to %s; Compose would load it implicitly", name, chCompose)
		}
	}
}

func TestClickHouseNeverReadByCode(t *testing.T) {
	// F11: no Go package imports a ClickHouse client and go.mod names none.
	gomod := string(mustRead(t, chRepoRoot+"/go.mod"))
	if strings.Contains(strings.ToLower(gomod), "clickhouse") {
		t.Fatal("go.mod names a ClickHouse module")
	}
	seen := 0
	err := filepath.WalkDir(chRepoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".worktrees", "node_modules", ".next", "artifacts":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		seen++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if strings.Contains(strings.ToLower(p), "clickhouse") {
				t.Errorf("%s imports %s: ClickHouse is never a read path", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Fatalf("scanned only %d Go source files", seen)
	}
}

// the task's test files hold no literal value for the ClickHouse password variables
// (LOCAL_CLICKHOUSE_PASSWORD of the Compose profile, CLICKHOUSE_PASSWORD of the container). The
// static check works on the parsed Go files with string constants folded, so quoting, raw strings
// and literal concatenation hide nothing:
//   - every "NAME=" ends its constant (no value after the "="), and every ${NAME:-...} default is empty;
//   - a constant ending in "NAME=" sits in one of three places only: concatenated with a direct
//     chRandHex(...) call (the value generated at run time), as the prefix of strings.HasPrefix
//     (filtering an inherited value), or alone in a []string literal (the refusal cases' empty
//     value); the generated form occurs exactly once per name;
//   - a constant that is exactly NAME appears only as a map index, a chAssertKeys argument or the
//     key of a non-string map entry (no Setenv, string map entry or join that could pair it with a
//     value);
//   - chRandHex is exactly the crypto/rand helper below, and the file imports no math/rand;
//   - the Python render test contains no "NAME=" and no non-empty ${NAME:-...} default.
var (
	chPasswordName    = regexp.MustCompile(`^(?:LOCAL_)?CLICKHOUSE_PASSWORD$`)
	chPasswordAssign  = regexp.MustCompile(`\b(?:LOCAL_)?CLICKHOUSE_PASSWORD[=]`)
	chPasswordDefault = regexp.MustCompile(`\$\{(?:LOCAL_)?CLICKHOUSE_PASSWORD:-([^}]*)\}`)
	chPackConstant    = regexp.MustCompile(`(?i)passw|clickhouse`)
)

// chPasswordConstants enumerates, as "file<TAB>parent node kind<TAB>quoted value", every outermost
// folded string constant of the two files that matches chPackConstant.
var chPasswordConstants = []string{
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"    profiles: [clickhouse]\\n\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"CLICKHOUSE_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"LOCAL_CLICKHOUSE_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"LOCAL_POSTGRES_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"LOCAL_VALKEY_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"clickhouse\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"clickhouse-pack-on\"",
	"clickhouse_integration_test.go\t*ast.BinaryExpr\t\"obs:\\n  clickhouse:\\n    enabled: true\\n    username: otel\\n    passwordSecretName: ch-guard-r181b\\n    server:\\n      enabled: true\\n      image: \\\"\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: clickhouse refusal does not name the variable (%v): %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: clickhouse state|exit = %q, want exited|64 (all: %v)\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: compose ps: %v: %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: compose up of the clickhouse profile succeeded; it must refuse: %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: otel-collector state|exit = %q, want created|0 (never started) (all: %v)\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: the refusal does not name obs.clickhouse.passwordSecretName: %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"%s password: the rendered start command did not exit 64 (%v): %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"CLICKHOUSE_PASSWORD is empty; set key password of the Secret named by obs.clickhouse.passwordSecretName\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"CLICKHOUSE_USER=otel\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"LOCAL_CLICKHOUSE_PASSWORD is unset or empty\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"LOCAL_CLICKHOUSE_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"SELECT count() FROM otel.otel_traces WHERE SpanName = 'clickhouse-pack-off'\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"SpanName for %s = %q (%v), want clickhouse-pack-on\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"clickhouse\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"clickhouse-pack-off\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"clickhouse-pack-on\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"clickhouse.yaml\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"compose up clickhouse profile: %v: %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"exec clickhouse-client --user \\\"$CLICKHOUSE_USER\\\" --password \\\"$CLICKHOUSE_PASSWORD\\\" --query 'SELECT 1'\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"exec clickhouse-client --user \\\"$CLICKHOUSE_USER\\\" --password \\\"$CLICKHOUSE_PASSWORD\\\" --query \\\"$0\\\"\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"p5-clickhouse-pack\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"pack-off span reached ClickHouse: %q (%v)\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"refusal without LOCAL_CLICKHOUSE_PASSWORD (unset and empty) asserted in %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"rendered clickhouse container = %+v, want the pinned image, a two-element command and one args script\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"start with a password: %v: %s\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"the render has no clickhouse Deployment\"",
	"clickhouse_integration_test.go\t*ast.CallExpr\t\"the server started with a password never authenticated its user (last: %q)\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"/etc/clickhouse-server/users.d\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"/var/lib/clickhouse\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"/var/log/clickhouse-server\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"CLICKHOUSE_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"LOCAL_CLICKHOUSE_PASSWORD=\"",
	"clickhouse_integration_test.go\t*ast.CompositeLit\t\"clickhouse\"",
	"clickhouse_integration_test.go\t*ast.IndexExpr\t\"clickhouse\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"/deploy/helm/platform/templates/clickhouse.yaml\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"/deploy/helm/platform/values-fragments/clickhouse.yaml\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"/deploy/local/otel-collector-clickhouse.yaml\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"/scripts/helm/clickhouse_pack_render_test.py\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"chPasswordConstants\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"clickhouse\"",
	"clickhouse_pack_test.go\t*ast.BinaryExpr\t\"clickhouse_integration_test.go\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s declares a clickhouse exporter with the pack off\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s imports %s: ClickHouse is never a read path\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s imports %s; the generated password must come from crypto/rand as rand\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s mentions clickhouse with the pack off\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s names chRandHex; only clickhouse_integration_test.go may\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s: a ClickHouse password reference has a non-empty default\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s: a literal value follows a ClickHouse password variable's \\\"=\\\"\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"%s: the ClickHouse password variable name is used outside a map index, chAssertKeys or a non-string map entry\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"(?i)passw|clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"(?i)passw|pwd|secret|token|credential|bearer|auth|private[_-]?key|api[_-]?key|access[_-]?key|key[_-]?(file|pem)\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"CLICKHOUSE_USER\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"\\\\$\\\\{(?:LOCAL_)?CLICKHOUSE_PASSWORD:-([^}]*)\\\\}\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"\\\\b(?:LOCAL_)?CLICKHOUSE_PASSWORD[=]\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"^(?:LOCAL_)?CLICKHOUSE_PASSWORD$\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"chPasswordConstants is used %d times outside its declaration, want exactly 1 (this check)\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse exporter create_schema = %#v, want true\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse exporter database = %q, want otel\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse exporter endpoint is not exactly %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse exporter password is not exactly the environment reference %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse exporter username = %q, want %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse networks\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"clickhouse_integration_test.go defines no chRandHex\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose %s CLICKHOUSE_PASSWORD is not exactly %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse CLICKHOUSE_USER = %q, want %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse entrypoint is not exactly the fail-closed password guard followed by exec /entrypoint.sh\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse entrypoint\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse environment\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse healthcheck test is not exactly the credentialed, non-empty-password SELECT 1\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse healthcheck test\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse healthcheck\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse image %v != images.lock %q\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse networks = %v, want [local]\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse publishes a host port; it must stay on the internal network\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose otel-collector depends_on clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"compose otel-collector must depend on a healthy clickhouse, got %q\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"depends_on clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.enabled = %#v, want false\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.external\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.external.host is not the empty string\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.external.port = %#v, want 9000\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.server\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.server.enabled = %#v, want false\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.server.image is not the images.lock ClickHouse reference\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"fragment obs.clickhouse.username is not %s\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"go.mod names a ClickHouse module\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"pack-off pipeline %s exports to clickhouse: %v\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"pack-on clickhouse exporter\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"pack-on clickhouse retry_on_failure\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"pack-on clickhouse sending_queue\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"pack-on pipeline %s does not export to clickhouse: %v\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"password\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"run-time generated password assignments = %v, want exactly %v\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"scripts/helm/clickhouse_pack_render_test.py assigns a ClickHouse password variable\"",
	"clickhouse_pack_test.go\t*ast.CallExpr\t\"scripts/helm/clickhouse_pack_render_test.py gives a ClickHouse password reference a non-empty default\"",
	"clickhouse_pack_test.go\t*ast.CaseClause\t\"chPasswordConstants\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"                  key: password\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"                echo \\\"clickhouse: CLICKHOUSE_PASSWORD is empty; set key password of the Secret named by obs.clickhouse.passwordSecretName\\\" >&2\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"              if [ -z \\\"${CLICKHOUSE_PASSWORD:-}\\\" ]; then\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"            - name: CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"          # password in users.d, so that directory is writable while the root filesystem stays\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"          # read-only. The wrapper refuses an empty password before the entrypoint runs.\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"          echo \\\"clickhouse: LOCAL_CLICKHOUSE_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile clickhouse\\\" >&2\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"        if [ -z \\\"$${CLICKHOUSE_PASSWORD:-}\\\" ]; then\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"        password: ${env:CLICKHOUSE_PASSWORD}\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"      CLICKHOUSE_PASSWORD: ${LOCAL_CLICKHOUSE_PASSWORD:-}\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"      test: [\\\"CMD-SHELL\\\", \\\"[ -n \\\\\\\"$$CLICKHOUSE_PASSWORD\\\\\\\" ] && clickhouse-client --user \\\\\\\"$$CLICKHOUSE_USER\\\\\\\" --password \\\\\\\"$$CLICKHOUSE_PASSWORD\\\\\\\" --query 'SELECT 1'\\\"]\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"    password: ${env:CLICKHOUSE_PASSWORD}\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"  # Postgres and Valkey passwords into the gitignored deploy/local/.env and passes it to Compose,\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"  # healthcheck fails on an empty password. The check is in the start command, not in a\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"  # only ClickHouse user is `otel`, and it always has a password: LOCAL_CLICKHOUSE_PASSWORD is\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"  # that shell. No default password is ever written here. Unset or\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"  # variable, and never serves a passwordless user. The collector image has no shell to wrap, so\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"# Turning the pack on also needs obs.clickhouse.passwordSecretName: the name of an existing Secret\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"# whose key `password` holds the ClickHouse password. The in-chart server and the\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"Pack on also requires obs.clickhouse.passwordSecretName, an\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"The one user always has a password. It comes only from the\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"clickhouse_integration_test.go\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"clickhouse_pack_test.go\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"existing Secret (key `password`; no literal, no default, never created by the chart). The exporter\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"existing Secret named by obs.clickhouse.passwordSecretName (key `password`; no literal, no\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"key environment.CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"key exporters.clickhouse.password\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"takes the password from the collector's environment, filled from that Secret only.\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"value environment.CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"value exporters.clickhouse.password\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"{{- $chSecret = get $ch \\\"passwordSecretName\\\" | default \\\"\\\" -}}\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"{{- fail \\\"obs.clickhouse.passwordSecretName must name an existing Secret (key password) when obs.clickhouse.enabled; there is no default\\\" }}\"",
	"clickhouse_pack_test.go\t*ast.CompositeLit\t\"{{- fail \\\"values-fragments/clickhouse.yaml: obs.clickhouse.passwordSecretName must be a string\\\" }}\"",
	"clickhouse_pack_test.go\t*ast.IndexExpr\t\"CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.IndexExpr\t\"CLICKHOUSE_USER\"",
	"clickhouse_pack_test.go\t*ast.IndexExpr\t\"clickhouse\"",
	"clickhouse_pack_test.go\t*ast.IndexExpr\t\"password\"",
	"clickhouse_pack_test.go\t*ast.KeyValueExpr\t\"CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.KeyValueExpr\t\"LOCAL_CLICKHOUSE_PASSWORD\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"${LOCAL_CLICKHOUSE_PASSWORD:-}\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"${env:CLICKHOUSE_PASSWORD}\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"--config=/etc/otel/otel-collector-clickhouse.yaml\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"./otel-collector-clickhouse.yaml:/etc/otel/otel-collector-clickhouse.yaml:ro\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"ClickHouse\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"[ -n \\\"$$CLICKHOUSE_PASSWORD\\\" ] && clickhouse-client --user \\\"$$CLICKHOUSE_USER\\\" --password \\\"$$CLICKHOUSE_PASSWORD\\\" --query 'SELECT 1'\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"clickhouse\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"if [ -z \\\"$${CLICKHOUSE_PASSWORD:-}\\\" ]; then\\n  echo \\\"clickhouse: LOCAL_CLICKHOUSE_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile clickhouse\\\" >&2\\n  exit 64\\nfi\\nexec /entrypoint.sh\\n\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"opt-in ClickHouse\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"otel-collector-clickhouse.yaml\"",
	"clickhouse_pack_test.go\t*ast.ValueSpec\t\"tcp://clickhouse:9000?dial_timeout=10s\"",
}

const chRandHexSource = `func chRandHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}`

// chFold returns the value of a string constant expression (literals, parentheses and +).
func chFold(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return chFold(v.X)
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		x, okX := chFold(v.X)
		y, okY := chFold(v.Y)
		return x + y, okX && okY
	}
	return "", false
}

func chCallName(e ast.Expr) string {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return ""
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if pkg, ok := f.X.(*ast.Ident); ok {
			return pkg.Name + "." + f.Sel.Name
		}
	}
	return ""
}

func TestClickHouseTestFilesHoldNoLiteralPassword(t *testing.T) {
	generated := map[string]int{}
	seen := map[string]bool{}
	allowlistUses := 0
	for _, name := range []string{"clickhouse_integration_test.go", "clickhouse_pack_test.go"} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var stack []ast.Node
		var randHexIdents []*ast.Ident
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Names) == 1 && spec.Names[0].Name == "chPasswordConstants" {
				return false // the allowlist itself (its one use is counted below)
			}
			var parent ast.Node
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, n)
			if ident, ok := n.(*ast.Ident); ok {
				switch ident.Name {
				case "chRandHex":
					randHexIdents = append(randHexIdents, ident)
				case "chPasswordConstants":
					allowlistUses++
				}
			}
			expr, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			value, ok := chFold(expr)
			if !ok {
				return true
			}
			if p, isExpr := parent.(ast.Expr); isExpr {
				if _, folds := chFold(p); folds {
					return true // only the outermost constant is checked
				}
			}
			where := fset.Position(n.Pos()).String()
			if chPackConstant.MatchString(value) {
				seen[name+"\t"+reflect.TypeOf(parent).String()+"\t"+strconv.Quote(value)] = true
			}
			for _, m := range chPasswordDefault.FindAllStringSubmatch(value, -1) {
				if m[1] != "" {
					t.Errorf("%s: a ClickHouse password reference has a non-empty default", where)
				}
			}
			for _, loc := range chPasswordAssign.FindAllStringIndex(value, -1) {
				if loc[1] != len(value) {
					t.Errorf("%s: a literal value follows a ClickHouse password variable's \"=\"", where)
					continue
				}
				key := strings.TrimSuffix(value[loc[0]:], "=")
				switch p := parent.(type) {
				case *ast.BinaryExpr:
					if p.Op == token.ADD && p.X == expr && chCallName(p.Y) == "chRandHex" {
						generated[key]++
						continue
					}
				case *ast.CallExpr:
					if chCallName(p) == "strings.HasPrefix" && len(p.Args) == 2 && p.Args[1] == expr {
						continue
					}
				case *ast.CompositeLit:
					if value == key+"=" {
						continue
					}
				}
				t.Errorf("%s: %s's \"=\" is not concatenated with chRandHex(...), a strings.HasPrefix prefix or an empty refusal value", where, key)
			}
			if chPasswordName.MatchString(value) {
				switch p := parent.(type) {
				case *ast.IndexExpr:
					if p.Index == expr {
						return true
					}
				case *ast.CallExpr:
					if chCallName(p) == "chAssertKeys" {
						return true
					}
				case *ast.KeyValueExpr:
					if _, isString := chFold(p.Value); p.Key == expr && !isString {
						return true // a count or other non-string value, never a password
					}
				}
				t.Errorf("%s: the ClickHouse password variable name is used outside a map index, chAssertKeys or a non-string map entry", where)
			}
			return true
		})
		if name != "clickhouse_integration_test.go" {
			if len(randHexIdents) != 0 {
				t.Errorf("%s names chRandHex; only clickhouse_integration_test.go may", name)
			}
			continue
		}
		for _, imp := range file.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "math/rand") || (path == "crypto/rand" && imp.Name != nil) {
				t.Errorf("%s imports %s; the generated password must come from crypto/rand as rand", name, path)
			}
		}
		var randHex *ast.FuncDecl
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "chRandHex" || fn.Recv != nil {
				continue
			}
			randHex = fn
			var buf bytes.Buffer
			if err := format.Node(&buf, fset, fn); err != nil {
				t.Fatal(err)
			}
			if buf.String() != chRandHexSource {
				t.Errorf("chRandHex is not exactly the crypto/rand helper")
			}
		}
		if randHex == nil {
			t.Error("clickhouse_integration_test.go defines no chRandHex")
		}
		// Every chRandHex identifier is the top-level helper or resolves to
		// it; a closure, variable, parameter, method or range variable of that name fails.
		for _, ident := range randHexIdents {
			if randHex == nil || (ident != randHex.Name && (ident.Obj == nil || ident.Obj.Decl != randHex)) {
				t.Errorf("%s: chRandHex is declared or resolved other than as the top-level crypto/rand helper", fset.Position(ident.Pos()))
			}
		}
	}
	// The allowlist: every outermost folded string constant in both
	// files that mentions a password or ClickHouse, in any case, is one of the enumerated
	// (file, parent node kind, value) entries; a new spelling, split or case of a name fails.
	var unexpected, unused []string
	allowed := map[string]bool{}
	for _, entry := range chPasswordConstants {
		allowed[entry] = true
		if !seen[entry] {
			unused = append(unused, entry)
		}
	}
	for entry := range seen {
		if !allowed[entry] {
			unexpected = append(unexpected, entry)
		}
	}
	sort.Strings(unexpected)
	sort.Strings(unused)
	for _, entry := range unexpected {
		t.Errorf("folded constant outside the allowlist: %s", entry)
	}
	for _, entry := range unused {
		t.Errorf("allowlist entry no longer present (remove it): %s", entry)
	}
	if allowlistUses != 1 {
		t.Errorf("chPasswordConstants is used %d times outside its declaration, want exactly 1 (this check)", allowlistUses)
	}
	if want := map[string]int{"LOCAL_CLICKHOUSE_PASSWORD": 1, "CLICKHOUSE_PASSWORD": 1}; !reflect.DeepEqual(generated, want) {
		t.Errorf("run-time generated password assignments = %v, want exactly %v", generated, want)
	}
	render := string(mustRead(t, chRepoRoot+"/scripts/helm/clickhouse_pack_render_test.py"))
	if chPasswordAssign.MatchString(render) {
		t.Error("scripts/helm/clickhouse_pack_render_test.py assigns a ClickHouse password variable")
	}
	for _, m := range chPasswordDefault.FindAllStringSubmatch(render, -1) {
		if m[1] != "" {
			t.Error("scripts/helm/clickhouse_pack_render_test.py gives a ClickHouse password reference a non-empty default")
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
