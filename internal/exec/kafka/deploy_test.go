package kafka

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const repoRoot = "../../.."

// kafkaImage is the broker every test and the Compose profile run: the deploy/images.lock pin.
const kafkaImage = "docker.io/apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837"

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// composeService returns the body of one top-level service of the local Compose file.
func composeService(t *testing.T, compose, name string) (string, bool) {
	t.Helper()
	lines := strings.Split(compose, "\n")
	for i, line := range lines {
		if line != "  "+name+":" {
			continue
		}
		var body []string
		for _, next := range lines[i+1:] {
			if next != "" && !strings.HasPrefix(next, "   ") && !strings.HasPrefix(next, "  #") {
				break
			}
			body = append(body, next)
		}
		return strings.Join(body, "\n"), true
	}
	return "", false
}

// F3: the Kafka broker exists locally only under the `kafka` Compose profile, runs the image
// pinned in deploy/images.lock and never changes a default service.
func TestKafkaComposeProfile(t *testing.T) {
	var locked string
	for _, line := range strings.Split(readRepo(t, "deploy/images.lock"), "\n") {
		if strings.HasPrefix(line, "Apache Kafka ") {
			locked = strings.TrimPrefix(line, "Apache Kafka ")
		}
	}
	if !regexp.MustCompile(`^docker\.io/apache/kafka:4\.3\.1@sha256:[a-f0-9]{64}$`).MatchString(locked) {
		t.Fatalf("deploy/images.lock Kafka pin: %q", locked)
	}
	if kafkaImage != locked {
		t.Fatalf("kafkaImage %q differs from deploy/images.lock %q", kafkaImage, locked)
	}
	compose := readRepo(t, "deploy/local/docker-compose.yml")
	service, ok := composeService(t, compose, "kafka")
	if !ok {
		t.Fatal("deploy/local/docker-compose.yml has no kafka service")
	}
	for _, want := range []string{"    profiles: [kafka]\n", "    image: " + locked + "\n", "KAFKA_PROCESS_ROLES: broker,controller", `- "127.0.0.1:${LOCAL_KAFKA_PORT:-19092}:${LOCAL_KAFKA_PORT:-19092}"`} {
		if !strings.Contains(service+"\n", want) {
			t.Fatalf("kafka service lacks %q:\n%s", want, service)
		}
	}
	if strings.Contains(service, "0.0.0.0") && strings.Contains(service, "ports:\n      - \"0.0.0.0") {
		t.Fatal("the broker must publish on loopback only")
	}
	if strings.Count(compose, "apache/kafka") != 1 || strings.Count(compose, "profiles: [kafka]") != 1 {
		t.Fatal("exactly one service carries the Kafka image and profile")
	}
	// Default services (no profile) are unchanged in number: the pack adds nothing to `make up`.
	for _, name := range []string{"postgres", "valkey", "oidc-mock", "control-api", "ui"} {
		body, ok := composeService(t, compose, name)
		if !ok || strings.Contains(body, "profiles:") || strings.Contains(strings.ToLower(body), "kafka") {
			t.Fatalf("default service %s must stay profile-free and Kafka-free", name)
		}
	}
}

// F28: the local broker never starts without a credential. Read as YAML, the
// kafka service takes its only password from LOCAL_KAFKA_PASSWORD with no default, its start
// command refuses an unset or empty password (exit 64, naming the variable) before it runs the
// image entrypoint, every listener that leaves the container requires SASL, and neither the
// JAAS line nor the healthcheck holds a literal password.
func TestKafkaComposeRequiresCredential(t *testing.T) {
	parsed, err := kafkaServiceOf(readRepo(t, "deploy/local/docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	service, ok := parsed.(map[string]any)
	if !ok {
		t.Fatalf("kafka service is %T", parsed)
	}
	environment, ok := service["environment"].(map[string]any)
	if !ok {
		t.Fatalf("kafka environment must be a mapping: %T", service["environment"])
	}
	env := func(key string) string {
		value, _ := environment[key].(string)
		return value
	}
	// The password is external and has no default; Compose `${VAR:?}` is not used.
	if env("LOCAL_KAFKA_PASSWORD") != "${LOCAL_KAFKA_PASSWORD:-}" {
		t.Fatalf("LOCAL_KAFKA_PASSWORD must be passed through with no default: %q", env("LOCAL_KAFKA_PASSWORD"))
	}
	_, block, _ := composeKafkaBlock(t)
	text := strings.Join(block, "\n")
	// `$${` is the script's own shell expansion (escaped for Compose); a single `${` is Compose's.
	interpolated := regexp.MustCompile(`(^|[^$])\$\{LOCAL_KAFKA_PASSWORD[^}]*\}`).FindAllString(text, -1)
	if strings.Contains(text, ":?") || len(interpolated) != 1 || !strings.HasSuffix(interpolated[0], "${LOCAL_KAFKA_PASSWORD:-}") {
		t.Fatalf("the password is interpolated exactly once, without a default and without ${VAR:?}: %q", interpolated)
	}
	for _, key := range []string{"env_file", "command", "secrets", "configs", "volumes", "extends", "labels"} {
		if _, present := service[key]; present {
			t.Fatalf("kafka service must not set %s", key)
		}
	}
	// Listeners: the controller stays on the container loopback; everything else needs SASL.
	protocols := map[string]string{}
	for _, pair := range strings.Split(env("KAFKA_LISTENER_SECURITY_PROTOCOL_MAP"), ",") {
		name, protocol, ok := strings.Cut(pair, ":")
		if !ok {
			t.Fatalf("protocol map entry %q", pair)
		}
		protocols[name] = protocol
	}
	listeners := strings.Split(env("KAFKA_LISTENERS"), ",")
	if len(listeners) != 2 || len(protocols) != 2 {
		t.Fatalf("exactly a client and a controller listener: %v %v", listeners, protocols)
	}
	for _, listener := range listeners {
		name, address, ok := strings.Cut(listener, "://")
		if !ok {
			t.Fatalf("listener %q", listener)
		}
		switch protocol := protocols[name]; {
		case name == env("KAFKA_CONTROLLER_LISTENER_NAMES"):
			if protocol != "PLAINTEXT" || address != "127.0.0.1:9093" {
				t.Fatalf("the controller listener must stay on the container loopback: %s %s", listener, protocol)
			}
		case protocol != "SASL_PLAINTEXT" && protocol != "SASL_SSL":
			t.Fatalf("listener %s must require SASL, has %q", listener, protocol)
		}
	}
	if env("KAFKA_INTER_BROKER_LISTENER_NAME") != "CLIENT" || protocols["CLIENT"] != "SASL_PLAINTEXT" ||
		env("KAFKA_SASL_ENABLED_MECHANISMS") != "PLAIN" || env("KAFKA_SASL_MECHANISM_INTER_BROKER_PROTOCOL") != "PLAIN" ||
		!strings.HasPrefix(env("KAFKA_ADVERTISED_LISTENERS"), "CLIENT://127.0.0.1:") || strings.Contains(env("KAFKA_ADVERTISED_LISTENERS"), ",") {
		t.Fatalf("the one advertised listener is the SASL client listener on loopback: %v", environment)
	}
	for key := range environment {
		if strings.Contains(key, "JAAS") || strings.Contains(key, "OPTS") {
			t.Fatalf("no JAAS or JVM option may be set in the environment block (the start command builds it): %s", key)
		}
	}
	// The start command: the guard is the first statement, before anything runs.
	entrypoint, ok := service["entrypoint"].([]any)
	if !ok || len(entrypoint) != 3 || entrypoint[0] != "/bin/sh" || entrypoint[1] != "-c" {
		t.Fatalf("kafka entrypoint must be /bin/sh -c <script>: %v", service["entrypoint"])
	}
	script, _ := entrypoint[2].(string)
	const guard = "if [ -z \"$${LOCAL_KAFKA_PASSWORD:-}\" ]; then\n" +
		"  echo \"kafka: LOCAL_KAFKA_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile kafka\" >&2\n" +
		"  exit 64\nfi\n"
	if !strings.HasPrefix(script, guard) {
		t.Fatalf("the start command must begin with the password guard:\n%s", script)
	}
	const launch = "exec /__cacert_entrypoint.sh /etc/kafka/docker/run\n"
	if !strings.HasSuffix(script, launch) || strings.Count(script, "exec ") != 1 || strings.Count(script, "docker/run") != 1 {
		t.Fatalf("the image entrypoint runs once, last, after the guard:\n%s", script)
	}
	// Every password in the script is the variable; no quoted literal follows password= or user_<name>=.
	literal := regexp.MustCompile(`(password|user_[a-z]+)=\\"`)
	for _, match := range literal.FindAllStringIndex(script, -1) {
		if !strings.HasPrefix(script[match[1]:], `$$LOCAL_KAFKA_PASSWORD\"`) {
			t.Fatalf("a JAAS line holds a literal password near %q", script[match[0]:min(len(script), match[1]+24)])
		}
	}
	if got := len(literal.FindAllStringIndex(script, -1)); got != 3 {
		t.Fatalf("the script sets the client password once and the broker password and its user entry once each, found %d", got)
	}
	healthcheck, _ := service["healthcheck"].(map[string]any)
	test, _ := healthcheck["test"].([]any)
	if len(test) != 2 || test[0] != "CMD-SHELL" ||
		test[1] != "/opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server 127.0.0.1:$$LOCAL_KAFKA_PORT --command-config /tmp/kafka-client.properties >/dev/null 2>&1" {
		t.Fatalf("the healthcheck authenticates with the generated client file and holds no credential: %v", test)
	}
}

// F25: the Kafka client is linked only by the pack, and the pack only by its own workload:
// no other binary can open a Kafka socket, whatever the pack flag.
func TestKafkaClientOnlyInPack(t *testing.T) {
	const client, pack = "github.com/twmb/franz-go", "github.com/pingalert/agent-guard/internal/exec/kafka"
	clientUsers, packUsers := map[string]bool{}, map[string]bool{}
	scanned := 0
	err := filepath.WalkDir(repoRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repoRoot, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel != "." && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "node_modules" || rel == "ui") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		scanned++
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imported == client || strings.HasPrefix(imported, client+"/") {
				clientUsers[filepath.ToSlash(filepath.Dir(rel))] = true
			}
			if imported == pack || strings.HasPrefix(imported, pack+"/") {
				packUsers[filepath.ToSlash(filepath.Dir(rel))] = true
			}
			for _, other := range []string{"github.com/segmentio/kafka-go", "github.com/IBM/sarama", "github.com/Shopify/sarama", "github.com/confluentinc/"} {
				if strings.HasPrefix(imported, other) {
					t.Errorf("%s imports another Kafka client %s", rel, imported)
				}
			}
		}
		return nil
	})
	if err != nil || scanned < 500 {
		t.Fatalf("scan: %d files, %v", scanned, err)
	}
	if len(clientUsers) != 1 || !clientUsers["internal/exec/kafka"] {
		t.Fatalf("franz-go must be imported by internal/exec/kafka only: %v", clientUsers)
	}
	if len(packUsers) != 1 || !packUsers["cmd/kafka-publisher"] {
		t.Fatalf("internal/exec/kafka must be imported by cmd/kafka-publisher only: %v", packUsers)
	}
	for _, protected := range []string{"internal/shared/events/publisher.go", "internal/shared/events/outbox.go", "cmd/outbox-publisher/main.go"} {
		if strings.Contains(strings.ToLower(readRepo(t, protected)), "kafka") {
			t.Fatalf("%s must not know the Kafka pack", protected)
		}
	}
}

// F26: the staging enablement command never fakes staging: without a target it exits 3
// (BLOCKED) and writes no evidence; a wrong evidence path or image is a usage error.
func TestStagingEnablementScriptIsBlocked(t *testing.T) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	evidence := ".local/kafka-enablement/results.json"
	run := func(env []string, args ...string) (int, string) {
		cmd := exec.Command("bash", append([]string{"scripts/e2e/kafka_enablement.sh"}, args...)...)
		cmd.Dir = root
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), out.String()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, out.String()
	}
	code, out := run(nil, "--image", kafkaImage, "--evidence", evidence)
	if code != 3 || !strings.Contains(out, "BLOCKED") || !strings.Contains(out, "No evidence written") {
		t.Fatalf("without a staging target: exit %d\n%s", code, out)
	}
	// A partial target is still no target.
	code, out = run([]string{"STAGING_KUBECONFIG=/nonexistent", "STAGING_KAFKA_BROKERS=broker.example.org:9093"}, "--image", kafkaImage, "--evidence", evidence)
	if code != 3 || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("partial staging target: exit %d\n%s", code, out)
	}
	for name, args := range map[string][]string{
		"no arguments":   nil,
		"other evidence": {"--image", kafkaImage, "--evidence", ".local/kafka/results.json"},
		"unpinned image": {"--image", "docker.io/apache/kafka:4.3.1", "--evidence", evidence},
		"other image":    {"--image", strings.Replace(kafkaImage, "4.3.1", "4.3.0", 1), "--evidence", evidence},
		"unknown flag":   {"--image", kafkaImage, "--evidence", evidence, "--fake-staging"},
	} {
		if code, out := run(nil, args...); code != 2 {
			t.Fatalf("%s: exit %d\n%s", name, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".local/kafka-enablement")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the blocked staging command left a staging evidence directory: %v", err)
	}
}

// The ledger is a cursor beside the canonical outbox: tenant-scoped, forced RLS, no foreign
// key onto outbox_events (a purge of the canonical table must never be blocked), no DELETE.
func TestLedgerMigrationShape(t *testing.T) {
	up := readRepo(t, "migrations/0015_outbox_sink_deliveries.up.sql")
	var sql []string
	for _, line := range strings.Split(up, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			sql = append(sql, line)
		}
	}
	body := strings.Join(sql, "\n")
	for _, want := range []string{"tenant_id uuid NOT NULL", "ENABLE ROW LEVEL SECURITY", "FORCE ROW LEVEL SECURITY",
		"USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)", "WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)",
		"REVOKE ALL ON outbox_sink_deliveries FROM PUBLIC", "PRIMARY KEY (tenant_id, sink, outbox_id)",
		// UPDATE on the five mutable columns only: tenant_id, sink and outbox_id are immutable.
		"\nGRANT SELECT, INSERT, UPDATE (state, attempts, available_at, settled_at, reason) ON outbox_sink_deliveries TO tenancy_app;"} {
		if !strings.Contains(body, want) {
			t.Fatalf("migration lacks %q", want)
		}
	}
	if strings.Count(body, "GRANT") != 1 {
		t.Fatal("the migration grants exactly once")
	}
	for _, forbidden := range []string{"REFERENCES", "outbox_events", "DELETE", "BYPASSRLS", "SECURITY DEFINER", "payload"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("migration must not contain %q", forbidden)
		}
	}
	if !strings.Contains(readRepo(t, "migrations/0015_outbox_sink_deliveries.down.sql"), "DROP TABLE IF EXISTS outbox_sink_deliveries;") {
		t.Fatal("down migration must drop only the ledger")
	}
}
