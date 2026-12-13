package kafka

import (
	"encoding/json"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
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

// credential tests are allowlists. Every line of the pack's deployable files and
// non-test sources that could carry a credential must equal one of the exact lines enumerated
// in testdata/credential-lines.golden, and the settings that can carry one (the Compose
// service, the shipped fragment, the files of the pack) are compared as closed sets or exact
// strings. A test that only rejects known-bad literals is not a guard.
//
// After a reviewed change to one of these files, regenerate the enumeration with
//
//	go test ./internal/exec/kafka -run TestCredentialLinesAreAllowlisted -update-credential-lines
//
// and review the diff of the golden file line by line. A run with the flag rewrites the file and
// then FAILS: updating is a deliberate, separate action, so a passing run is always a comparing
// run.
var updateCredentialLines = flag.Bool("update-credential-lines", false, "rewrite testdata/credential-lines.golden from the current files (review the diff)")

// credentialMention is deliberately broad: credential words, key material, anything that
// reads the environment or a file, every URL, every string escape (an escaped key name must
// not slip past the words), the Go forms that can carry a credential with no such word on the
// line (a byte-slice literal, a Settings or Config literal), and every line that touches the
// database URL (dsn, database-url, sql.Open). Files that are small enough are not filtered at
// all (wholeFiles): every one of their lines is enumerated.
var credentialMention = regexp.MustCompile(`(?i)pass|secret|token|sasl|credential|jaas|keystore|truststore|private|bearer|api[_-]?key|auth|user|keyfile|key material|\.key\b|\.crt|\.pem|://|env|\bos\.|ioutil|readfile|\[\]byte\("|Settings\{|Config\{|\bdsn\b|database-url|sql\.Open|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[0-7]{3}`)

const credentialGolden = "testdata/credential-lines.golden"

// packSources are the pack's non-test Go files: a closed list (a new file must be added here
// and to the golden enumeration by a reviewed change).
var packSources = map[string][]string{
	"internal/exec/kafka": {"config.go", "ledger.go", "metrics.go", "pack.go", "producer.go", "receiver.go", "record.go", "relay.go"},
	"cmd/kafka-publisher": {"main.go"},
}

// packDeployFiles are the only files under deploy/ that may mention Kafka at all.
var packDeployFiles = []string{
	"deploy/helm/platform/templates/kafka-publisher.yaml",
	"deploy/helm/platform/templates/p6-values-fragments.yaml",
	"deploy/helm/platform/values-fragments/kafka.yaml",
	"deploy/helm/platform/values.schema.json",
	"deploy/images.lock",
	"deploy/local/docker-compose.yml",
	"deploy/toolchain.toml",
}

// composeKafkaService is the exact Kafka service of the local stack, line for line (
//): a single-node broker whose client listener requires SASL/PLAIN, whose only password
// comes from LOCAL_KAFKA_PASSWORD with no default, and whose start command refuses to run
// without it. Loopback only.
var composeKafkaService = []string{
	"  kafka:",
	"    profiles: [kafka]",
	"    image: " + kafkaImage,
	"    environment:",
	"      LOCAL_KAFKA_PASSWORD: ${LOCAL_KAFKA_PASSWORD:-}",
	"      LOCAL_KAFKA_PORT: ${LOCAL_KAFKA_PORT:-19092}",
	`      KAFKA_NODE_ID: "1"`,
	"      KAFKA_PROCESS_ROLES: broker,controller",
	"      KAFKA_LISTENERS: CLIENT://:${LOCAL_KAFKA_PORT:-19092},CONTROLLER://127.0.0.1:9093",
	"      KAFKA_ADVERTISED_LISTENERS: CLIENT://127.0.0.1:${LOCAL_KAFKA_PORT:-19092}",
	"      KAFKA_CONTROLLER_LISTENER_NAMES: CONTROLLER",
	"      KAFKA_INTER_BROKER_LISTENER_NAME: CLIENT",
	"      KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: CONTROLLER:PLAINTEXT,CLIENT:SASL_PLAINTEXT",
	"      KAFKA_SASL_ENABLED_MECHANISMS: PLAIN",
	"      KAFKA_SASL_MECHANISM_INTER_BROKER_PROTOCOL: PLAIN",
	"      KAFKA_CONTROLLER_QUORUM_VOTERS: 1@127.0.0.1:9093",
	`      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: "1"`,
	`      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: "1"`,
	`      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: "1"`,
	`      KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS: "0"`,
	`      KAFKA_AUTO_CREATE_TOPICS_ENABLE: "false"`,
	"    entrypoint:",
	"      - /bin/sh",
	"      - -c",
	"      - |",
	`        if [ -z "$${LOCAL_KAFKA_PASSWORD:-}" ]; then`,
	`          echo "kafka: LOCAL_KAFKA_PASSWORD is unset or empty; export it in the shell that runs docker compose --profile kafka" >&2`,
	"          exit 64",
	"        fi",
	`        case "$$LOCAL_KAFKA_PASSWORD" in *[!A-Za-z0-9._~-]*)`,
	`          echo "kafka: LOCAL_KAFKA_PASSWORD may hold only letters, digits, dot, underscore, tilde and hyphen" >&2`,
	"          exit 64 ;;",
	"        esac",
	"        umask 077",
	`        printf '%s\n' "security.protocol=SASL_PLAINTEXT" "sasl.mechanism=PLAIN" "sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username=\"publisher\" password=\"$$LOCAL_KAFKA_PASSWORD\";" > /tmp/kafka-client.properties`,
	`        export KAFKA_LISTENER_NAME_CLIENT_PLAIN_SASL_JAAS_CONFIG="org.apache.kafka.common.security.plain.PlainLoginModule required username=\"publisher\" password=\"$$LOCAL_KAFKA_PASSWORD\" user_publisher=\"$$LOCAL_KAFKA_PASSWORD\";"`,
	"        exec /__cacert_entrypoint.sh /etc/kafka/docker/run",
	"    ports:",
	`      - "127.0.0.1:${LOCAL_KAFKA_PORT:-19092}:${LOCAL_KAFKA_PORT:-19092}"`,
	"    healthcheck:",
	`      test: ["CMD-SHELL", "/opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server 127.0.0.1:$$LOCAL_KAFKA_PORT --command-config /tmp/kafka-client.properties >/dev/null 2>&1"]`,
	"      interval: 5s",
	"      timeout: 10s",
	"      retries: 30",
	"    networks: [local, edge]",
}

// kafkaSchemaNode is the exact exec.events node of the closed values schema (descriptions
// left out): the property names are a closed set and no property carries a default, an
// example, a constant or an enumeration.
const kafkaSchemaNode = `{"additionalProperties":false,"properties":{"kafka":{"additionalProperties":false,"properties":{` +
	`"brokers":{"items":{"$ref":"#/definitions/hostPort"},"maxItems":32,"type":"array","uniqueItems":true},` +
	`"enabled":{"type":"boolean"},` +
	`"image":{"pattern":"^$|^[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$","type":"string"},` +
	`"saslMechanism":{"pattern":"^(|PLAIN|SCRAM-SHA-256|SCRAM-SHA-512)$","type":"string"},` +
	`"secretName":{"$ref":"#/definitions/optionalSecret"},` +
	`"tls":{"type":"boolean"},` +
	`"topicPrefix":{"pattern":"^[a-z]([a-z0-9.-]{0,126}[a-z0-9])?$","type":"string"}},` +
	`"required":["enabled"],"type":"object"}},"required":["kafka"],"type":"object"}`

// wholeFiles are enumerated line for line, whatever their lines say: a literal with no
// credential word on its line cannot hide in them.
var wholeFiles = map[string]bool{"scripts/e2e/kafka_enablement.sh": true}

// shippedFragment is every non-comment line of values-fragments/kafka.yaml: the pack off, no
// image, no Secret name, no broker, TLS on, no SASL mechanism.
var shippedFragment = []string{
	"exec:",
	"  events:",
	"    kafka:",
	"      enabled: false",
	`      image: ""`,
	`      secretName: ""`,
	"      brokers: []",
	"      topicPrefix: platform.events",
	"      tls: true",
	`      saslMechanism: ""`,
}

// credentialFiles are the files whose credential-mentioning lines are enumerated.
func credentialFiles() []string {
	files := []string{
		"deploy/helm/platform/templates/kafka-publisher.yaml",
		"deploy/helm/platform/values-fragments/kafka.yaml",
		"deploy/local/docker-compose.yml#kafka",
		"scripts/e2e/kafka_enablement.sh",
	}
	for dir, names := range packSources {
		for _, name := range names {
			files = append(files, dir+"/"+name)
		}
	}
	sort.Strings(files)
	return files
}

// composeKafkaBlock returns the Kafka service of the Compose file with its leading comment.
func composeKafkaBlock(t *testing.T) (comment, service []string, rest []string) {
	t.Helper()
	comment, service, rest, err := splitComposeService(strings.Split(readRepo(t, "deploy/local/docker-compose.yml"), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return comment, service, rest
}

// splitComposeService cuts the `kafka` service out of the lines of a Compose file. The service
// is a YAML mapping: it runs to the last line indented by four or more spaces that precedes
// the next key at a lesser indentation. A blank line or a comment line does not end a mapping,
// so a key written after one still belongs to the service and is part of the block.
func splitComposeService(lines []string) (comment, service, rest []string, err error) {
	start := -1
	for i, line := range lines {
		if line == "  kafka:" {
			if start != -1 {
				return nil, nil, nil, errors.New("two kafka services")
			}
			start = i
		}
	}
	if start == -1 {
		return nil, nil, nil, errors.New("no kafka service")
	}
	first := start
	for first > 0 && strings.HasPrefix(lines[first-1], "  #") {
		first--
	}
	last := start
	for i := start + 1; i < len(lines); i++ {
		if trimmed := strings.TrimSpace(lines[i]); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue // neither ends the mapping; kept in the block when a service line follows
		}
		if !strings.HasPrefix(lines[i], "    ") {
			break
		}
		last = i
	}
	end := last + 1
	rest = append(append([]string(nil), lines[:first]...), lines[end:]...)
	return lines[first:start], lines[start:end], rest, nil
}

// composeFileName matches every name Compose could load as a project or override file.
var composeFileName = regexp.MustCompile(`(?i)compose.*\.ya?ml$`)

// strayComposeFiles lists the Compose files of a directory other than docker-compose.yml. A
// second file (an auto-discovered docker-compose.override.yml above all) merges into the
// services of the first, so it could re-open the kafka service without naming it in a way a
// text search sees.
func strayComposeFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var stray []string
	for _, entry := range entries {
		// docker-compose.verdict-rotation.yml is the tracked opt-in overlay; it is never
		// merged by default and carries no Kafka service, so it is allowed by name.
		if name := entry.Name(); name != "docker-compose.yml" && name != "docker-compose.verdict-rotation.yml" && composeFileName.MatchString(name) {
			stray = append(stray, name)
		}
	}
	return stray, nil
}

// kafkaServiceOf decodes Compose YAML and returns its kafka service as YAML itself sees it,
// refusing any other service whose decoded name mentions Kafka.
func kafkaServiceOf(text string) (any, error) {
	var doc struct {
		Services map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	for name := range doc.Services {
		if name != "kafka" && strings.Contains(strings.ToLower(name), "kafka") {
			return nil, errors.New("a second service names Kafka: " + name)
		}
	}
	service, ok := doc.Services["kafka"]
	if !ok {
		return nil, errors.New("no kafka service")
	}
	return service, nil
}

func credentialLinesOf(t *testing.T, file string) []string {
	t.Helper()
	var lines []string
	if file == "deploy/local/docker-compose.yml#kafka" {
		comment, service, _ := composeKafkaBlock(t)
		lines = append(comment, service...)
	} else {
		lines = strings.Split(readRepo(t, file), "\n")
	}
	var out []string
	for _, line := range lines {
		if wholeFiles[file] || credentialMention.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

// modulePlaceholder stands for the module path in the allowlist file, so the allowlist holds under any
// module name (the public export rewrites it) without the file itself changing.
const modulePlaceholder = "{module}"

// moduleToPlaceholder swaps the module path in a quoted import path of line for the placeholder.
func moduleToPlaceholder(line, module string) string {
	return strings.ReplaceAll(line, `"`+module+"/", `"`+modulePlaceholder+"/")
}

// moduleFromGoMod reads the module path from the repository's go.mod.
func moduleFromGoMod(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.SplitN(line, "//", 2)[0])
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], "\"`")
		}
	}
	t.Fatal("go.mod has no module line")
	return ""
}

func TestModuleToPlaceholderIsModuleIndependent(t *testing.T) {
	for _, module := range []string{"example.com/one", "github.com/pingalert/agent-guard"} {
		got := moduleToPlaceholder("\t\""+module+"/internal/adapters/secrets\"", module)
		if got != "\t\"{module}/internal/adapters/secrets\"" {
			t.Fatalf("module %s: %q", module, got)
		}
	}
	if got := moduleToPlaceholder(`"github.com/twmb/franz-go"`, "example.com/one"); got != `"github.com/twmb/franz-go"` {
		t.Fatalf("a foreign import must stay as it is: %q", got)
	}
}

func renderCredentialGolden(t *testing.T) string {
	t.Helper()
	module := moduleFromGoMod(t)
	var b strings.Builder
	b.WriteString("# Allowlist: every line of the Kafka pack's deployable files and non-test sources that\n")
	b.WriteString("# mentions a credential, key material, an environment or file read, a URL or a string escape.\n")
	b.WriteString("# Exact lines, in file order. Regenerate with -update-credential-lines and review the diff.\n")
	for _, file := range credentialFiles() {
		b.WriteString("## " + file + "\n")
		if wholeFiles[file] {
			b.WriteString("# (every line of this file)\n")
		}
		for _, line := range credentialLinesOf(t, file) {
			if strings.HasPrefix(line, "## ") {
				t.Fatalf("%s: a line starts like a section header", file)
			}
			b.WriteString(moduleToPlaceholder(line, module) + "\n")
		}
	}
	return b.String()
}

// errGoldenRewritten is what an update run returns after it wrote the file: never a pass.
var errGoldenRewritten = errors.New("the allowlist was rewritten; review the diff and run again without the flag")

// checkCredentialGolden compares the enumeration with the allowlist file. With update it
// rewrites the file and still fails, so a run that updated can never also report a pass.
func checkCredentialGolden(got, path string, update bool) error {
	if update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			return err
		}
		return errGoldenRewritten
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if want := string(wantBytes); got != want {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
		section := ""
		for i := 0; i < len(gotLines) || i < len(wantLines); i++ {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if strings.HasPrefix(g, "## ") && g == w {
				section = g
			}
			if g != w {
				return errors.New("a credential-mentioning line is not in the allowlist (" + section + ", line " + strconv.Itoa(i+1) + " of the enumeration)\n  file now:  " + strconv.Quote(g) + "\n  allowlist: " + strconv.Quote(w))
			}
		}
	}
	return nil
}

// TestCredentialLinesAreAllowlisted: the exact enumerated set of credential-mentioning lines.
func TestCredentialLinesAreAllowlisted(t *testing.T) {
	if err := checkCredentialGolden(renderCredentialGolden(t), credentialGolden, *updateCredentialLines); err != nil {
		t.Fatal(err)
	}
	// The sentinels of the word list itself: each kind of mention is recognised.
	bs := string(rune(92)) // a backslash, so this file holds no escape of its own
	for _, line := range []string{"password: x", "PASSWD=x", "secretKeyRef:", "a token", "KAFKA_SASL_X", "credential", "jaas", "ssl.keystore", "truststore", "private", "Bearer x",
		"api_key", "apikey", "Auth{", "username", "keyfile", "tls.key", "ca.crt", "a.pem", "kafka://b", `getenv("X")`, "os.Environ()", `os.LookupEnv("X")`, "syscall.Getenv", "os.ReadFile(p)", "os.Open(p)", "ioutil.ReadAll", "envFrom:", "env_file:", bs + "x5f", bs + "u005f", bs + "137",
		`x := []byte("v")`, "NewConfig(Settings{a, b})", "cfg = Config{a, b}", "log.Print(string(dsn))", `provider.Get(ctx, "database-url")`, `sql.Open("postgres", s)`} {
		if !credentialMention.MatchString(line) {
			t.Fatalf("%q is not recognised as a credential mention", line)
		}
	}
}

// TestCredentialGoldenUpdateRunFails: a run that rewrites the allowlist is never a pass. The
// update path writes the file and returns an error; only a following comparing run can pass.
func TestCredentialGoldenUpdateRunFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential-lines.golden")
	if err := os.WriteFile(path, []byte("## stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const current = "## file\nline\n"
	if err := checkCredentialGolden(current, path, false); err == nil {
		t.Fatal("a stale allowlist compared equal")
	}
	if err := checkCredentialGolden(current, path, true); !errors.Is(err, errGoldenRewritten) {
		t.Fatalf("an update run must fail after it rewrote the allowlist: %v", err)
	}
	if written, err := os.ReadFile(path); err != nil || string(written) != current {
		t.Fatalf("the update run did not write the enumeration: %q %v", written, err)
	}
	if err := checkCredentialGolden(current, path, false); err != nil {
		t.Fatalf("the comparing run after an update: %v", err)
	}
	if *updateCredentialLines {
		t.Fatal("this run has -update-credential-lines: it rewrites the allowlist and cannot pass")
	}
}

// TestComposeServiceBlockBoundary: the service block follows YAML, not blank lines. A key
// placed after a blank or comment line is still part of the kafka service (and therefore of the
// exact comparison); the next service, a top-level key and trailing comments are not.
func TestComposeServiceBlockBoundary(t *testing.T) {
	lines := func(text string) []string { return strings.Split(text, "\n") }
	base := "services:\n  # lead\n  kafka:\n    image: x\n    networks: [local]\n"
	for name, c := range map[string]struct {
		tail    string
		service []string
	}{
		"next top-level key":         {"\nnetworks:\n  local:\n", []string{"  kafka:", "    image: x", "    networks: [local]"}},
		"next service":               {"\n  # other\n  other:\n    image: y\n", []string{"  kafka:", "    image: x", "    networks: [local]"}},
		"key after a blank line":     {"\n    command: [\"a\"]\n\nnetworks:\n", []string{"  kafka:", "    image: x", "    networks: [local]", "", `    command: ["a"]`}},
		"key after a comment line":   {"  # note\n    env_file: [./a.env]\n\nnetworks:\n", []string{"  kafka:", "    image: x", "    networks: [local]", "  # note", "    env_file: [./a.env]"}},
		"key after an indented note": {"    # note\n\n    labels:\n      a: b\nnetworks:\n", []string{"  kafka:", "    image: x", "    networks: [local]", "    # note", "", "    labels:", "      a: b"}},
		"end of file":                {"", []string{"  kafka:", "    image: x", "    networks: [local]"}},
	} {
		comment, service, rest, err := splitComposeService(lines(base + c.tail))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(service, c.service) || !reflect.DeepEqual(comment, []string{"  # lead"}) {
			t.Fatalf("%s: service block %q (comment %q), want %q", name, service, comment, c.service)
		}
		if got := len(comment) + len(service) + len(rest); got != len(lines(base+c.tail)) {
			t.Fatalf("%s: %d lines accounted for, file has %d", name, got, len(lines(base+c.tail)))
		}
	}
	for name, text := range map[string]string{"no service": "services:\n  other:\n", "two services": base + "  kafka:\n    image: y\n"} {
		if _, _, _, err := splitComposeService(lines(text)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// TestSecondComposeFileIsRefused: deploy/local holds exactly one Compose file. Every other
// spelling Compose would load is recognised.
func TestSecondComposeFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	stray := []string{"Compose.Override.YML", "compose.yaml", "docker-compose.kafka.yml", "docker-compose.override.yml"}
	for _, name := range append([]string{"docker-compose.yml", "otel-collector.yaml", "Dockerfile.control-api", ".env.example", "compose-notes.txt"}, stray...) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := strayComposeFiles(dir)
	if err != nil || !reflect.DeepEqual(got, stray) {
		t.Fatalf("stray Compose files %v (%v), want %v", got, err, stray)
	}
	// A service whose key is spelled with a YAML escape is still the kafka service for YAML.
	bs := string(rune(92))
	if _, err := kafkaServiceOf("services:\n  kafka:\n    image: x\n  \"k" + bs + "x61fka2\":\n    image: y\n"); err == nil {
		t.Fatal("a second service with an escaped Kafka name was accepted")
	}
	if _, err := kafkaServiceOf("services:\n  kafka:\n    image: x\n  \"k" + bs + "x61fka\":\n    image: y\n"); err == nil {
		t.Fatal("a duplicate kafka service spelled with an escape was accepted")
	}
}

// TestCredentialSurfaceIsClosed: the structured settings that can carry a credential are
// exact: the Compose service line for line, the shipped fragment key for key, and the set of
// files that belong to the pack.
func TestCredentialSurfaceIsClosed(t *testing.T) {
	_, service, rest := composeKafkaBlock(t)
	// What YAML itself reads as the kafka service equals what the reviewed lines say, so no
	// spelling of the file can attach a key to the service outside the compared block.
	parsed, err := kafkaServiceOf(readRepo(t, "deploy/local/docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := kafkaServiceOf("services:\n" + strings.Join(composeKafkaService, "\n") + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, reviewed) {
		t.Fatalf("the kafka service as YAML reads it differs from the reviewed service:\n  now:      %v\n  reviewed: %v", parsed, reviewed)
	}
	if stray, err := strayComposeFiles(filepath.Join(repoRoot, "deploy", "local")); err != nil || len(stray) != 0 {
		t.Fatalf("deploy/local must hold docker-compose.yml as its only Compose file: %v %v", stray, err)
	}
	if strings.Join(service, "\n") != strings.Join(composeKafkaService, "\n") {
		for i := 0; i < len(service) || i < len(composeKafkaService); i++ {
			var g, w string
			if i < len(service) {
				g = service[i]
			}
			if i < len(composeKafkaService) {
				w = composeKafkaService[i]
			}
			if g != w {
				t.Fatalf("the Compose kafka service is not the exact reviewed service at line %d\n  now:      %q\n  reviewed: %q", i+1, g, w)
			}
		}
	}
	for i, line := range rest {
		if strings.Contains(strings.ToLower(line), "kafka") {
			t.Fatalf("the Compose file mentions Kafka outside the kafka service: line %d %q", i+1, line)
		}
	}

	var fragment []string
	for _, line := range strings.Split(readRepo(t, "deploy/helm/platform/values-fragments/kafka.yaml"), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			fragment = append(fragment, line)
		}
	}
	if strings.Join(fragment, "\n") != strings.Join(shippedFragment, "\n") {
		t.Fatalf("the shipped fragment is not the exact reviewed pack-off fragment:\n%s", strings.Join(fragment, "\n"))
	}

	// The schema node of the pack is exact: closed property names, no default or example.
	var schema struct {
		Properties struct {
			Exec struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"exec"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(readRepo(t, "deploy/helm/platform/values.schema.json")), &schema); err != nil {
		t.Fatal(err)
	}
	var node any
	if err := json.Unmarshal(schema.Properties.Exec.Properties["events"], &node); err != nil {
		t.Fatalf("values.schema.json has no exec.events node: %v", err)
	}
	stripDescriptions(node)
	canonical, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	var buffer strings.Builder
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(node); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSuffix(buffer.String(), "\n"); got != kafkaSchemaNode {
		t.Fatalf("the exec.events schema node is not the exact reviewed node (%d bytes canonical):\n  now:      %s\n  reviewed: %s", len(canonical), got, kafkaSchemaNode)
	}

	// The pack's Go files are a closed list.
	for dir, want := range packSources {
		entries, err := os.ReadDir(filepath.Join(repoRoot, filepath.FromSlash(dir)))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, entry := range entries {
			if entry.IsDir() {
				if entry.Name() != "testdata" {
					t.Fatalf("%s: unexpected directory %s", dir, entry.Name())
				}
				continue
			}
			if !strings.HasSuffix(entry.Name(), ".go") {
				t.Fatalf("%s: unexpected file %s", dir, entry.Name())
			}
			if !strings.HasSuffix(entry.Name(), "_test.go") {
				got = append(got, entry.Name())
			}
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: non-test Go files %v, reviewed list %v", dir, got, want)
		}
	}
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var testdata []string
	for _, entry := range entries {
		testdata = append(testdata, entry.Name())
	}
	if strings.Join(testdata, ",") != "credential-lines.golden,parity-cloudevent.json,parity-record.json" {
		t.Fatalf("testdata is a closed set: %v", testdata)
	}

	// The pack owns exactly one script.
	scripts, err := filepath.Glob(filepath.Join(repoRoot, "scripts", "e2e", "*afka*"))
	if err != nil || len(scripts) != 1 || filepath.Base(scripts[0]) != "kafka_enablement.sh" {
		t.Fatalf("scripts/e2e Kafka files: %v %v", scripts, err)
	}

	// No other file under deploy/ may mention Kafka: a credential cannot hide in a second file.
	var mentioning []string
	err = filepath.WalkDir(filepath.Join(repoRoot, "deploy"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		// deploy/local/.env and .env.* are generated by scripts/local_compose.py init-env for a
		// running local stack and are gitignored (.gitignore lines 6-8: .env, .env.*, with
		// !.env.example kept tracked); the generated ones are not deploy files, so the closed-list
		// check skips them and still reads the tracked .env.example.
		if name := entry.Name(); strings.HasPrefix(name, ".env") && name != ".env.example" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repoRoot, path)
		if strings.Contains(strings.ToLower(string(data)), "kafka") || strings.Contains(strings.ToLower(rel), "kafka") {
			mentioning = append(mentioning, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(mentioning)
	if strings.Join(mentioning, "\n") != strings.Join(packDeployFiles, "\n") {
		t.Fatalf("files under deploy/ that mention Kafka:\n%s\nreviewed list:\n%s", strings.Join(mentioning, "\n"), strings.Join(packDeployFiles, "\n"))
	}
	// The fragment loader and the lock mention Kafka only in these exact lines.
	for file, want := range map[string][]string{
		"deploy/images.lock":    {"Apache Kafka " + kafkaImage},
		"deploy/toolchain.toml": {`"Apache Kafka" = "4.3.1"`, `"Apache Kafka" = "` + kafkaImage + `"`},
		"deploy/helm/platform/templates/p6-values-fragments.yaml": {
			"kafka.yaml, object-store-replication.yaml and saas-inventory.yaml. They are loaded at render time and are never",
			`{{- $kafka := .Files.Get "values-fragments/kafka.yaml" -}}`,
			"{{- if or $a2a $marketplace $shadow $kafka $replication $saasInventory }}",
			"{{- if $kafka }}",
			"  kafka.yaml: |",
			`{{ $kafka | trimSuffix "\n" | indent 4 }}`,
		},
	} {
		var got []string
		for _, line := range strings.Split(readRepo(t, file), "\n") {
			if strings.Contains(strings.ToLower(line), "kafka") {
				got = append(got, line)
			}
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s mentions Kafka in other lines than the reviewed ones:\n%s", file, strings.Join(got, "\n"))
		}
	}
}

// stripDescriptions removes the free-text description of every schema object (documentation,
// compared nowhere) so the rest of the node can be compared exactly.
func stripDescriptions(node any) {
	switch value := node.(type) {
	case map[string]any:
		if _, isSchema := value["type"]; isSchema {
			delete(value, "description")
		}
		for _, child := range value {
			stripDescriptions(child)
		}
	case []any:
		for _, child := range value {
			stripDescriptions(child)
		}
	}
}

// The Postgres passwords of the integration fixtures are generated per run, never committed
//: the superuser password of the container, the application role's password, every
// password a test connection opens with, and the throwaway LOCAL_POSTGRES_PASSWORD the Compose
// broker fixture interpolates are each a randomHex value of at least 16 bytes from
// crypto/rand. This makes the claim a test result of the unit run rather than a sentence in a
// report. The fixture file has the integration build tag; it is parsed, not compiled, here.
func TestPostgresFixturePasswordsArePerRun(t *testing.T) {
	const fixture = "integration_test.go"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fixture, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if problems := postgresFixturePasswordProblems(file); len(problems) > 0 {
		t.Fatalf("%s:\n  %s", fixture, strings.Join(problems, "\n  "))
	}
	// Negative control: the same file with the container password replaced by a literal.
	mutated, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	const site = "password := randomHex(16)"
	if !strings.Contains(string(mutated), site) {
		t.Fatalf("%s: the generated container password %q is gone", fixture, site)
	}
	literal, err := parser.ParseFile(token.NewFileSet(), fixture, strings.Replace(string(mutated), site, `password := "fixture"`, 1), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(postgresFixturePasswordProblems(literal)) == 0 {
		t.Fatal("negative control: a literal container password was not reported")
	}
}

func postgresFixturePasswordProblems(file *ast.File) []string {
	var problems []string
	importsRand := false
	for _, spec := range file.Imports {
		importsRand = importsRand || spec.Path.Value == `"crypto/rand"`
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
			funcs[fn.Name.Name] = fn
		}
	}
	// randomHex reads crypto/rand.
	readsRand := false
	if fn := funcs["randomHex"]; fn != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Read" {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "rand" {
						readsRand = true
					}
				}
			}
			return true
		})
	}
	if !importsRand || !readsRand {
		problems = append(problems, "randomHex does not read crypto/rand")
	}
	isRandomHex := func(expr ast.Expr) bool {
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return false
		}
		if name, ok := call.Fun.(*ast.Ident); !ok || name.Name != "randomHex" {
			return false
		}
		size, ok := call.Args[0].(*ast.BasicLit)
		if !ok || size.Kind != token.INT {
			return false
		}
		n, err := strconv.Atoi(size.Value)
		return err == nil && n >= 16
	}
	check := func(name string, rules map[string]int, visit func(fn *ast.FuncDecl, generated map[string]bool, found map[string]int)) {
		fn := funcs[name]
		if fn == nil {
			problems = append(problems, name+" is gone")
			return
		}
		// Identifiers assigned exactly once in the function, from randomHex.
		assigned := map[string]int{}
		generated := map[string]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if assign, ok := n.(*ast.AssignStmt); ok {
				for i, lhs := range assign.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						assigned[id.Name]++
						if len(assign.Rhs) == len(assign.Lhs) && isRandomHex(assign.Rhs[i]) {
							generated[id.Name] = true
						}
					}
				}
			}
			return true
		})
		for id := range generated {
			if assigned[id] != 1 {
				delete(generated, id)
			}
		}
		found := map[string]int{}
		visit(fn, generated, found)
		for rule, least := range rules {
			if found[rule] < least {
				problems = append(problems, name+": "+rule+": "+strconv.Itoa(found[rule])+" per-run sites, want at least "+strconv.Itoa(least))
			}
		}
	}
	isGenerated := func(expr ast.Expr, generated map[string]bool) bool {
		if id, ok := expr.(*ast.Ident); ok {
			return generated[id.Name]
		}
		return isRandomHex(expr)
	}
	stringLit := func(expr ast.Expr) string {
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return ""
		}
		value, err := strconv.Unquote(lit.Value)
		if err != nil {
			return ""
		}
		return value
	}
	check("startPostgres", map[string]int{"POSTGRES_PASSWORD": 1, "role password": 1, "open": 2}, func(fn *ast.FuncDecl, generated map[string]bool, found map[string]int) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				if stringLit(n.Key) == "POSTGRES_PASSWORD" {
					if !isGenerated(n.Value, generated) {
						problems = append(problems, "startPostgres: POSTGRES_PASSWORD is not generated per run")
						return true
					}
					found["POSTGRES_PASSWORD"]++
				}
			case *ast.BinaryExpr:
				if n.Op == token.ADD && strings.HasSuffix(stringLit(n.X), "PASSWORD '") {
					if !isGenerated(n.Y, generated) {
						problems = append(problems, "startPostgres: a role password is not generated per run")
						return true
					}
					found["role password"]++
				}
			case *ast.CallExpr:
				if name, ok := n.Fun.(*ast.Ident); ok && name.Name == "open" && len(n.Args) == 2 {
					if !isGenerated(n.Args[1], generated) {
						problems = append(problems, "startPostgres: a connection opens with a password that is not generated per run")
						return true
					}
					found["open"]++
				}
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "UserPassword" && len(n.Args) == 2 {
					// The one URL builder takes the password from its caller (open), checked above.
					if id, ok := n.Args[1].(*ast.Ident); !ok || id.Name != "pass" {
						problems = append(problems, "startPostgres: the connection URL password is not the open parameter")
					}
				}
			}
			return true
		})
	})
	check("newLocalBroker", map[string]int{"LOCAL_POSTGRES_PASSWORD": 1}, func(fn *ast.FuncDecl, generated map[string]bool, found map[string]int) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if bin, ok := n.(*ast.BinaryExpr); ok && bin.Op == token.ADD && stringLit(bin.X) == "LOCAL_POSTGRES_PASSWORD=" {
				if !isGenerated(bin.Y, generated) {
					problems = append(problems, "newLocalBroker: LOCAL_POSTGRES_PASSWORD is not generated per run")
					return true
				}
				found["LOCAL_POSTGRES_PASSWORD"]++
			}
			return true
		})
	})
	return problems
}
