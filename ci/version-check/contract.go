package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
)

type Entry struct {
	Component string `json:"component"`
	Expected  string `json:"expected"`
	Actual    string `json:"actual"`
	Source    string `json:"source"`
	SHA256    string `json:"sha256,omitempty"`
	Status    string `json:"status"`
}

var digest = regexp.MustCompile(`@sha256:[a-f0-9]{64}$`)
var checksum = regexp.MustCompile(`^[a-f0-9]{64}$`)
var exact = regexp.MustCompile(`^(?:v?[0-9]+(?:\.[0-9]+){1,3}|RELEASE\.[0-9TZ-]+|release-[0-9.]+)$`)
var exactGoModule = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$`)
var nextIntegrity = regexp.MustCompile(`(?m)^  next@16\.5\.3:\n    resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)\}`)

// https://registry.npmjs.org/next/16.5.3 dist.integrity (publisher tarball). Eight security advisories of
// 2026-12-15 affect 16.0.0 to 16.5.1; 16.5.2 is the first release that fixes them.
const approvedNextIntegrity = "sha512-B70cRnJcU6bYtTNOp3dA2kQypTQ1hLvqUvKqK/nsuRDXOj6dMpsC3KLk2AFCE3ZAM22/9ZRRbnOkuonQN4k1tA=="

// https://registry.npmjs.org/pnpm/12.29.0 dist.integrity (publisher tarball). pnpm 12.0.0 to 12.9.x carry the
// critical GHSA-jg5c-8mvg-5wph. The pin file must name this version, the lock must record this integrity, and the
// root packageManager must carry the same digest in hex, the form Corepack checks a download against.
const approvedPnpmVersion = "12.29.0"
const approvedPnpmIntegrity = "sha512-3q6a4pKKUXx0tiL0aCmoYSZcAk2KJvCQDVUaiU8CaVG4w6i/oJzM2hUtNUra4p/eozZn9nrWsZwHlFClI5oocQ=="

var pnpmIntegrity = regexp.MustCompile(`(?m)^  pnpm@` + regexp.QuoteMeta(approvedPnpmVersion) + `:\n    resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)\}`)

// corepackDigest gives an npm sha512 integrity in the form packageManager carries it: sha512.<hex>.
func corepackDigest(integrity string) string {
	sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(integrity, "sha512-"))
	if err != nil || len(sum) != 64 {
		return ""
	}
	return "sha512." + hex.EncodeToString(sum)
}

// pnpm 12 writes the package-manager lock and application lock as separate
// YAML documents. The application importer in the second document is effective.
func lockImporter(data string) (map[string][2]string, error) {
	documents := strings.Split(strings.TrimSpace(data), "\n---\n")
	if len(documents) != 2 {
		return nil, fmt.Errorf("expected two pnpm lock documents (multiple YAML documents or hand-merged lock)")
	}
	manager, err := parseLockDocument(documents[0])
	if err != nil {
		return nil, err
	}
	app, err := parseLockDocument(documents[1])
	if err != nil {
		return nil, err
	}
	if _, ok := manager["packageManagerDependencies/pnpm"]; !ok {
		return nil, fmt.Errorf("missing package manager importer")
	}
	for name := range manager {
		if name != "packageManagerDependencies/pnpm" {
			return nil, fmt.Errorf("unapproved manager importer dependency %s", name)
		}
	}
	for name := range app {
		if !strings.HasPrefix(name, "dependencies/") && !strings.HasPrefix(name, "devDependencies/") {
			return nil, fmt.Errorf("unapproved application importer dependency %s", name)
		}
		manager[name] = app[name]
	}
	return manager, nil
}

func parseLockDocument(data string) (map[string][2]string, error) {
	result := map[string][2]string{}
	seen := map[string]bool{}
	section, group, dependency := "", "", ""
	documents := 0
	importerSeen := false
	for _, line := range strings.Split(data, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			documents++
			if documents > 1 || len(seen) > 0 {
				return nil, fmt.Errorf("multiple YAML documents")
			}
			continue
		}
		if trimmed == "..." {
			return nil, fmt.Errorf("multiple YAML documents")
		}
		depth := len(line) - len(strings.TrimLeft(line, " "))
		if strings.Contains(line[:depth], "\t") {
			return nil, fmt.Errorf("tab-indented lockfile")
		}
		if depth == 0 {
			key := strings.TrimSuffix(strings.SplitN(trimmed, ":", 2)[0], ":")
			if seen[key] {
				return nil, fmt.Errorf("duplicate root key %s", key)
			}
			seen[key] = true
			if key != "lockfileVersion" && key != "settings" && key != "importers" && key != "packages" && key != "snapshots" {
				return nil, fmt.Errorf("unapproved root key %s", key)
			}
			if key == "lockfileVersion" && trimmed != "lockfileVersion: '9.0'" {
				return nil, fmt.Errorf("unsupported lockfile version")
			}
			section, group, dependency = key, "", ""
			continue
		}
		if section != "importers" {
			continue
		}
		if depth == 2 {
			if trimmed != ".:" {
				return nil, fmt.Errorf("unapproved importer %s", trimmed)
			}
			if importerSeen {
				return nil, fmt.Errorf("duplicate root importer")
			}
			importerSeen = true
			group, dependency = "", ""
		} else if depth == 4 {
			if trimmed == "configDependencies: {}" {
				group, dependency = "", ""
				continue
			}
			group = strings.TrimSuffix(trimmed, ":")
			if group != "dependencies" && group != "devDependencies" && group != "packageManagerDependencies" && group != "configDependencies" {
				return nil, fmt.Errorf("unapproved importer group %s", group)
			}
			dependency = ""
		} else if depth == 6 {
			dependency = strings.Trim(strings.TrimSuffix(trimmed, ":"), "'")
			if _, exists := result[group+"/"+dependency]; exists {
				return nil, fmt.Errorf("duplicate dependency %s", dependency)
			}
			result[group+"/"+dependency] = [2]string{}
		} else if depth == 8 {
			if dependency == "" {
				return nil, fmt.Errorf("orphan importer pin")
			}
			parts := strings.SplitN(trimmed, ": ", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("malformed importer pin %s", trimmed)
			}
			pin := result[group+"/"+dependency]
			if parts[0] == "specifier" {
				pin[0] = parts[1]
			} else if parts[0] == "version" {
				pin[1] = parts[1]
			} else {
				return nil, fmt.Errorf("unapproved importer attribute %s", parts[0])
			}
			result[group+"/"+dependency] = pin
		} else {
			return nil, fmt.Errorf("malformed importer indentation %d", depth)
		}
	}
	if !seen["lockfileVersion"] || !seen["importers"] || !seen["packages"] || !importerSeen {
		return nil, fmt.Errorf("missing lockfile sections")
	}
	return result, nil
}

// approvedScannerPins audits the AppSec scanner pins independently of the pin file: each scanner's version, and
// its pin-file table with exactly these fields and values.
var approvedScannerPins = map[string]struct {
	version string
	table   string
	fields  map[string]string
}{
	"gosec":       {"2.29.0", "scanner_gosec", map[string]string{"release": "https://api.github.com/repos/securego/gosec/releases/tags/v2.29.0", "checksums_file": "gosec_2.29.0_checksums.txt", "checksums_file_sha256": "defad574c673241264dc89f21678fffec3770026279d3948cfb13ee96203daab"}},
	"gitleaks":    {"8.30.1", "scanner_gitleaks", map[string]string{"release": "https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1", "checksums_file": "gitleaks_8.30.1_checksums.txt", "checksums_file_sha256": "061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae"}},
	"govulncheck": {"1.8.0", "scanner_govulncheck", map[string]string{"module": "golang.org/x/vuln", "module_version": "v1.8.0", "module_sum": "h1:clG4qBU6zH5VKjti8n5j8BBuYzoSha392xXMkXS351U=", "origin": "https://go.googlesource.com/vuln", "origin_commit": "709015412431dd2b5b28a53c06c70bc02d49074c", "install": "golang.org/x/vuln/cmd/govulncheck@v1.8.0"}},
	"OWASP ZAP":   {"2.17.0", "scanner_zap", map[string]string{"image": "docker.io/zaproxy/zap-stable:2.17.0@sha256:781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef"}},
}

// pinTables are the tables of the pin file; any other table is refused.
var pinTables = []string{"versions", "images", "minio_source", "scanner_gosec", "scanner_gitleaks",
	"scanner_govulncheck", "scanner_zap", "gvisor", "gvisor_linux_amd64", "gvisor_linux_arm64"}

func contract(path string) (map[string]string, map[string]string, map[string]string, error) {
	file, err := os.Open(path) // #nosec G304 -- CI-only tool; path is the --contract flag set by the CI job
	if err != nil {
		return nil, nil, nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, nil, nil, err
	}
	pins, err := toolchainpin.Parse(data)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, table := range slices.Sorted(maps.Keys(pins)) {
		if !slices.Contains(pinTables, table) {
			return nil, nil, nil, fmt.Errorf("unknown pin table [%s]", table)
		}
	}
	versions, images, source := map[string]string{}, map[string]string{}, map[string]string{}
	approvedImages := []string{"Go builder", "Node.js", "PostgreSQL", "Valkey", "Temporal Server", "Open Policy Agent", "OTel Collector Contrib", "OIDC mock", "ClamAV malware scanner", "Kyverno controller", "Envoy", "SPIRE server", "SPIRE agent", "SPIRE controller manager", "Distroless static runtime", "Apache Kafka", "ClickHouse", demoAgentImage}
	approvedSource := map[string]string{
		"Origin":        "https://github.com/minio/minio.git",
		"Tag":           "RELEASE.2025-09-07T16-13-09Z",
		"Tag object":    "01ce918d8279a20e4706b96a64396146894adee4",
		"Peeled commit": "07c3a429bfed433e49018cb0f78a52145d4bedeb",
		"Go":            "1.27.5",
	}
	for _, key := range slices.Sorted(maps.Keys(pins["minio_source"])) {
		if _, ok := approvedSource[key]; !ok {
			return nil, nil, nil, fmt.Errorf("unapproved MinIO source %s", key)
		}
		source[key] = pins["minio_source"][key]
	}
	for _, name := range slices.Sorted(maps.Keys(pins["images"])) {
		value := pins["images"][name]
		if !slices.Contains(approvedImages, name) {
			return nil, nil, nil, fmt.Errorf("unapproved image: %s", name)
		}
		if !digest.MatchString(value) {
			return nil, nil, nil, fmt.Errorf("%s: missing immutable image digest", name)
		}
		images[name] = value
	}
	for _, name := range slices.Sorted(maps.Keys(pins["versions"])) {
		value := pins["versions"][name]
		if name != "kind node image" && !exact.MatchString(value) {
			return nil, nil, nil, fmt.Errorf("%s: floating or invalid version %s", name, value)
		}
		if pin, ok := approvedScannerPins[name]; ok {
			if value != pin.version {
				return nil, nil, nil, fmt.Errorf("%s: scanner pin drift: expected %s, got %s", name, pin.version, value)
			}
			if !maps.Equal(pins[pin.table], pin.fields) {
				return nil, nil, nil, fmt.Errorf("%s: scanner pin identity drift: [%s] is not the approved identity", name, pin.table)
			}
		}
		versions[name] = value
	}
	// Approved names are audited independently of the mutable pin file.
	for _, name := range []string{"Go", "Node.js", "pnpm", "Next.js", "React / React DOM", "TypeScript", "Vitest", "Playwright", "Buf CLI", "Protobuf Go runtime", "YAML Go decoder", "PostgreSQL", "Valkey", "Temporal Server", "Open Policy Agent", "OpenTelemetry Collector Contrib", "Kubernetes API/test baseline", "kind", "kind node image", "Helm", "OpenTofu", "Docker Compose", "Testcontainers for Go", "kubeconform", "Syft", "Cosign", "Trivy", "Hadolint", "golang-migrate", "Kyverno controller and CLI", "ClamAV malware scanner", "Envoy", "SPIRE", "SPIRE controller manager", "gVisor runsc", "Apache Kafka", "gosec", "gitleaks", "govulncheck", "OWASP ZAP", demoAgentPython, demoAgentFramework} {
		if versions[name] == "" {
			return nil, nil, nil, fmt.Errorf("missing approved contract entry: %s", name)
		}
	}
	for _, name := range approvedImages {
		if images[name] == "" {
			return nil, nil, nil, fmt.Errorf("missing approved image: %s", name)
		}
	}
	for name, expected := range approvedSource {
		if source[name] != expected {
			return nil, nil, nil, fmt.Errorf("MinIO source %s: expected %q, got %q", name, expected, source[name])
		}
	}
	return versions, images, source, nil
}

// Validate compares on-disk materializations to the toolchain pin file.
func Validate(root, source string) ([]Entry, error) {
	versions, images, sourceIdentity, err := contract(source)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	var problems []string
	read := func(path string) string {
		data, readErr := os.ReadFile(filepath.Join(root, path)) // #nosec G304 -- CI-only tool; path is a compiled-in materialization file under the repo root
		if readErr != nil {
			problems = append(problems, path+": "+readErr.Error())
			return ""
		}
		return string(data)
	}
	compare := func(name, expected, actual, source string) {
		entry := Entry{Component: name, Expected: expected, Actual: actual, Source: source, Status: "pass"}
		if expected != actual {
			entry.Status = "fail"
			problems = append(problems, fmt.Sprintf("%s in %s: expected %q, got %q", name, source, expected, actual))
		}
		entries = append(entries, entry)
	}
	for _, field := range []string{"Origin", "Tag", "Tag object", "Peeled commit", "Go"} {
		entries = append(entries, Entry{Component: "MinIO source " + field, Expected: sourceIdentity[field], Actual: sourceIdentity[field], Source: toolchainpin.Path + " [minio_source]", Status: "identity_only"})
	}
	toolNames := map[string]string{"golang": "Go", "nodejs": "Node.js", "pnpm": "pnpm", "buf": "Buf CLI", "kind": "kind", "helm": "Helm", "opentofu": "OpenTofu", "kubeconform": "kubeconform", "syft": "Syft", "cosign": "Cosign", "trivy": "Trivy", "hadolint": "Hadolint", "golang-migrate": "golang-migrate", "docker-compose": "Docker Compose", "kyverno": "Kyverno controller and CLI", "gosec": "gosec", "gitleaks": "gitleaks"}
	tools := map[string]string{}
	for _, line := range strings.Split(read(".tool-versions"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name, ok := toolNames[fields[0]]
		if !ok || len(fields) != 2 {
			problems = append(problems, ".tool-versions: unapproved tool "+fields[0])
			continue
		}
		if _, exists := tools[fields[0]]; exists {
			problems = append(problems, ".tool-versions: duplicate "+fields[0])
		}
		tools[fields[0]] = fields[1]
		compare(name, versions[name], fields[1], ".tool-versions")
	}
	for tool, name := range toolNames {
		if _, ok := tools[tool]; !ok && versions[name] != "" {
			problems = append(problems, ".tool-versions: missing "+tool)
		}
	}
	compare("Node.js", versions["Node.js"], strings.TrimSpace(read(".nvmrc")), ".nvmrc")
	goMod := read("go.mod")
	protobufOverride := "replace google.golang.org/protobuf v1.36.12-0.20260120151049-f2248ac996af => google.golang.org/protobuf v1.36.11"
	protobufSelected := "replace google.golang.org/protobuf v1.36.12 => google.golang.org/protobuf v1.36.11"
	protobufReplacements := 0
	protobufSelectedReplacements := 0
	for _, line := range strings.Split(goMod, "\n") {
		switch strings.TrimSpace(line) {
		case protobufOverride:
			protobufReplacements++
		case protobufSelected:
			protobufSelectedReplacements++
		}
	}
	protobufReplacementOK := protobufReplacements == 1 && protobufSelectedReplacements == 1
	if !protobufReplacementOK {
		problems = append(problems, "go.mod: required active google.golang.org/protobuf replacement missing")
	}
	if protobufReplacements > 1 {
		problems = append(problems, "go.mod: duplicate protobuf replacement")
	}
	for _, pair := range [][2]string{{"go", versions["Go"]}} {
		actual := ""
		for _, line := range strings.Split(goMod, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == pair[0] {
				actual = fields[1]
			}
		}
		compare(pair[0], pair[1], actual, "go.mod")
	}
	for module, name := range map[string]string{"github.com/testcontainers/testcontainers-go": "Testcontainers for Go", "github.com/golang-migrate/migrate/v4": "golang-migrate", "google.golang.org/protobuf": "Protobuf Go runtime", "gopkg.in/yaml.v3": "YAML Go decoder", "github.com/open-policy-agent/opa": "Open Policy Agent"} {
		if versions[name] == "" {
			continue
		}
		actual := ""
		for _, line := range strings.Split(goMod, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == module {
				actual = strings.TrimPrefix(fields[1], "v")
				if module == "google.golang.org/protobuf" && protobufReplacementOK && (actual == "1.36.12-0.20260120151049-f2248ac996af" || actual == "1.36.12") {
					actual = "1.36.11"
				}
			}
		}
		compare(module, versions[name], actual, "go.mod")
	}
	approved := map[string]string{
		"github.com/testcontainers/testcontainers-go":                 "v0.44.0",
		"github.com/testcontainers/testcontainers-go/modules/compose": "v0.44.0",
		"github.com/lib/pq":                        "v1.10.9",
		"github.com/golang-migrate/migrate/v4":     "v4.20.1",
		"google.golang.org/protobuf":               "v1.36.12",
		"gopkg.in/yaml.v3":                         "v3.0.1",
		"github.com/open-policy-agent/opa":         "v1.20.2",
		"github.com/prometheus/client_golang":      "v1.24.1",
		"github.com/santhosh-tekuri/jsonschema/v6": "v6.0.3",
		"github.com/spiffe/go-spiffe/v2":           "v2.8.2",
		// otel family v1.46.0 -> v1.47.0 (GO-2026-6974, GO-2026-6975).
		"go.opentelemetry.io/otel": "v1.47.0",
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp": "v1.47.0",
		"go.opentelemetry.io/otel/sdk":                                    "v1.47.0",
		"go.opentelemetry.io/otel/trace":                                  "v1.47.0",
		"go.temporal.io/api":                                              "v1.63.5",
		"go.temporal.io/sdk":                                              "v1.49.0",
		// Envoy ext_proc API
		// matching the pinned Envoy 1.39.1, and gRPC promoted from indirect at
		// the same version it already had.
		"github.com/envoyproxy/go-control-plane/envoy": "v1.39.0",
		"google.golang.org/grpc":                       "v1.83.2",
		// client-go for the sandbox
		// controller's Kubernetes grader runtime, at the Kubernetes 1.37.0 baseline.
		"k8s.io/api":          "v0.37.0",
		"k8s.io/apimachinery": "v0.37.0",
		"k8s.io/client-go":    "v0.37.0",
		// promoted from indirect
		// at the version it already had, for the data-plane bundle loader's zstd decoder.
		// v1.19.1 -> v1.20.5 (GO-2026-6865).
		"github.com/klauspost/compress": "v1.20.5",
		// Kafka client for
		// the optional exec.events.kafka pack. v1.21.6 is the newest tag that moves no existing
		// pin (v1.22.x requires klauspost/compress v1.20.0, v1.21.7 requires v1.19.2).
		"github.com/twmb/franz-go": "v1.21.6",
	}
	direct := make(map[string]int)
	var indirect []string
	for _, line := range strings.Split(goMod, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == protobufOverride || trimmed == protobufSelected {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "module" || fields[0] == "go" || fields[0] == "toolchain" || fields[0] == ")" || strings.HasPrefix(fields[0], "//") {
			continue
		}
		if fields[0] == "replace" {
			problems = append(problems, "go.mod: unapproved replacement "+line)
			continue
		}
		if fields[0] == "require" {
			if len(fields) == 1 || fields[1] == "(" {
				continue
			}
			fields = fields[1:]
		}
		if len(fields) < 2 || !exactGoModule.MatchString(fields[1]) {
			problems = append(problems, "go.mod: unapproved or floating dependency "+fields[0])
			continue
		}
		isIndirect := len(fields) == 4 && fields[2] == "//" && fields[3] == "indirect"
		if isIndirect {
			indirect = append(indirect, fields[0]+" "+fields[1])
		}
		if version, ok := approved[fields[0]]; ok {
			if isIndirect {
				problems = append(problems, "go.mod: required direct dependency marked indirect "+fields[0])
			}
			direct[fields[0]]++
			if fields[1] != version {
				problems = append(problems, "go.mod: unapproved version "+fields[0])
			}
		} else if !isIndirect {
			problems = append(problems, "go.mod: unapproved or floating dependency "+fields[0])
		}
	}
	for module := range approved {
		if direct[module] != 1 {
			problems = append(problems, fmt.Sprintf("go.mod: required direct dependency %s appears %d times", module, direct[module]))
		}
	}
	sort.Strings(indirect)
	graph := sha256.Sum256([]byte(strings.Join(indirect, "\n") + "\n"))
	// govulncheck-reachable indirect modules moved to
	// their lowest fixed releases (containerd/v2 v2.2.8, x/crypto v0.56.0, buildkit
	// v0.31.1, go-archive v0.3.0, plus moby/sys/user v0.4.1 required by go-archive).
	// containerd/v2 v2.2.8 -> v2.2.9 for GO-2026-6597.
	// the client-go v0.37.0 transitive delta (cbor v2.9.1,
	// structured-merge-diff v6.4.2, kube-openapi, k8s.io/utils, gnostic-models, json-patch.v4).
	// klauspost/compress v1.19.1 left the indirect set.
	// franz-go v1.21.6 adds pierrec/lz4/v4 v4.1.26 and
	// twmb/franz-go/pkg/kmsg v1.13.1 to the indirect set and changes nothing else.
	// x/net v0.60.0 fixes reachable HTTP/2 findings;
	// its reviewed companion closure is x/crypto v0.57.0, x/sys v0.48.0,
	// x/term v0.46.0, x/text v0.42.0 and x/sync v0.23.0. No other root pins moved.
	// containerd/v2 v2.2.10, go-jose/v4 v4.1.9, x/net v0.63.0,
	// x/crypto v0.59.0, x/sys v0.50.0, x/term v0.48.0, x/text v0.44.0, x/sync v0.25.0, otel metric,
	// sdk/metric and otlptrace v1.47.0, new indirect otel/log v1.47.0, genproto api/rpc 20260928230214-8a89bd6388cc.
	// User-approved 2026-12-11: x/net v0.64.0 (GO-2026-7051, GO-2026-7052) with the companion versions go get selects:
	// x/crypto v0.60.0, x/sync v0.25.0, x/sys v0.50.0, x/term v0.48.0, x/text v0.44.0. No other module moved.
	if hex.EncodeToString(graph[:]) != "248fc985edbb8125868d0d0d1a57516de51e8f364265e636de5d9caf4c82a190" {
		problems = append(problems, "go.mod: reviewed indirect graph fingerprint mismatch")
	}
	var pkg struct {
		PackageManager  string            `json:"packageManager"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(read("package.json")), &pkg); err != nil {
		problems = append(problems, "package.json: "+err.Error())
	}
	if versions["pnpm"] != approvedPnpmVersion {
		problems = append(problems, fmt.Sprintf("pnpm: expected the approved version %s, got %s", approvedPnpmVersion, versions["pnpm"]))
	}
	compare("pnpm", "pnpm@"+versions["pnpm"]+"+"+corepackDigest(approvedPnpmIntegrity), pkg.PackageManager, "package.json")
	packages := map[string]string{"next": "Next.js", "react": "React / React DOM", "react-dom": "React / React DOM", "typescript": "TypeScript", "vitest": "Vitest", "@playwright/test": "Playwright"}
	for name := range pkg.Dependencies {
		if packages[name] == "" {
			problems = append(problems, "package.json: unapproved dependency "+name)
		}
	}
	for name := range pkg.DevDependencies {
		if packages[name] == "" {
			problems = append(problems, "package.json: unapproved dependency "+name)
		}
	}
	lock := read("pnpm-lock.yaml")
	locked, lockErr := lockImporter(lock)
	if lockErr != nil {
		problems = append(problems, "pnpm-lock.yaml: "+lockErr.Error())
	}
	matches := nextIntegrity.FindAllStringSubmatch(lock, -1)
	if len(matches) != 1 || matches[0][1] != approvedNextIntegrity {
		problems = append(problems, "pnpm-lock.yaml: next@16.5.3 integrity differs from publisher tarball")
	}
	if found := pnpmIntegrity.FindAllStringSubmatch(lock, -1); len(found) != 1 || found[0][1] != approvedPnpmIntegrity {
		problems = append(problems, "pnpm-lock.yaml: pnpm@"+approvedPnpmVersion+" integrity differs from publisher tarball")
	}
	compare("pnpm lock", versions["pnpm"], locked["packageManagerDependencies/pnpm"][0], "pnpm-lock.yaml")
	compare("pnpm resolved", versions["pnpm"], locked["packageManagerDependencies/pnpm"][1], "pnpm-lock.yaml")
	for name, component := range packages {
		if versions[component] == "" {
			continue
		}
		actual := pkg.Dependencies[name]
		if actual == "" {
			actual = pkg.DevDependencies[name]
		}
		compare(name, versions[component], actual, "package.json")
		group := "dependencies"
		if pkg.DevDependencies[name] != "" {
			group = "devDependencies"
		}
		pin := locked[group+"/"+name]
		if pin[0] != versions[component] || (pin[1] != versions[component] && !strings.HasPrefix(pin[1], versions[component]+"(")) {
			problems = append(problems, "pnpm-lock.yaml: missing importer pin "+name+"@"+versions[component])
		}
	}
	imageLock := map[string]string{}
	for _, line := range strings.Split(read("deploy/images.lock"), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		index := strings.LastIndex(line, " ")
		if index < 1 {
			problems = append(problems, "deploy/images.lock: malformed row "+line)
			continue
		}
		name, value := line[:index], line[index+1:]
		if _, exists := imageLock[name]; exists {
			problems = append(problems, "deploy/images.lock: duplicate "+name)
		}
		imageLock[name] = value
		expected, ok := images[name]
		if name == "kind node image" {
			expected, ok = versions[name], true
		}
		if !ok {
			problems = append(problems, "deploy/images.lock: unapproved "+name)
			continue
		}
		compare(name, expected, value, "deploy/images.lock")
		if !digest.MatchString(value) {
			problems = append(problems, "deploy/images.lock: invalid digest for "+name)
		}
	}
	for name := range images {
		if imageLock[name] == "" {
			problems = append(problems, "deploy/images.lock: missing "+name)
		}
	}
	if imageLock["kind node image"] == "" {
		problems = append(problems, "deploy/images.lock: missing kind node image")
	}
	problems = append(problems, validateDemoAgent(read, compare, versions, images)...)
	checksumLock := read("ci/checksums.lock")
	seenChecksums := map[string]bool{}
	publishers := map[string]string{
		"Go": "https://go.dev/dl/?mode=json", "Node.js": "https://nodejs.org/dist/v24.21.0/SHASUMS256.txt",
		"kind": "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/", "kubeconform": "https://github.com/yannh/kubeconform/releases/download/v0.8.0/",
		"Buf CLI": "https://api.github.com/repos/bufbuild/buf/releases/tags/v1.73.0", "Helm": "https://get.helm.sh/helm-v4.3.0-",
		"OpenTofu": "https://api.github.com/repos/opentofu/opentofu/releases/tags/v1.12.6", "Docker Compose": "https://api.github.com/repos/docker/compose/releases/tags/v5.5.1",
		"Syft": "https://api.github.com/repos/anchore/syft/releases/tags/v1.52.0", "Cosign": "https://api.github.com/repos/sigstore/cosign/releases/tags/v3.1.3",
		"Trivy": "https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.74.0", "Hadolint": "https://api.github.com/repos/hadolint/hadolint/releases/tags/v2.15.1",
		"golang-migrate": "https://api.github.com/repos/golang-migrate/migrate/releases/tags/v4.20.1", "Kyverno controller and CLI": "https://api.github.com/repos/kyverno/kyverno/releases/tags/v1.19.1",
		"gosec": "https://api.github.com/repos/securego/gosec/releases/tags/v2.29.0", "gitleaks": "https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1",
	}
	// Publisher digests for the bootstrap binaries, verified against official listings.
	verified := map[string]string{
		"Go/darwin-arm64":                         "fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0",
		"Go/linux-amd64":                          "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91",
		"Go/linux-arm64":                          "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb",
		"Node.js/darwin-arm64":                    "6239d4cf92d864487ec8cd3615038f7b67e7f58b77b21cd2f09ea9fbd68065fe",
		"Node.js/linux-amd64":                     "fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6",
		"Node.js/linux-arm64":                     "6ad1325edbdb5649c379b75a237147a666c95d4f9ae8d340fef2d1575d289ad2",
		"kind/darwin-arm64":                       "0c8c7dbe5e23594a198b786c4bc13dacc101fa6196b0cb0b23a1ca44e61f4b4f",
		"kind/linux-amd64":                        "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d",
		"kind/linux-arm64":                        "20022bee6cfcd5086cb7234d218e3454e6090022f2a8f55d1fa7fcf42c3867a2",
		"kubeconform/darwin-arm64":                "f84f4dfbebf4a6b0b230385fa065a39ea35e02608c2b50d025dcf64775a69d67",
		"kubeconform/linux-amd64":                 "9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883",
		"kubeconform/linux-arm64":                 "1f53fc8e81258197a35e8603054162a5af1de8c5af13746c71ab680d9534ed87",
		"Buf CLI/darwin-arm64":                    "7eb1b167b729815b470e88d85cc1dbcb5d16bfbe73af248c9ed20cfbc4de060b",
		"Buf CLI/linux-amd64":                     "f8092c1be08d5606a8d22b4ae0e4079dd690154cebb4894dc5e24a5046093aff",
		"Buf CLI/linux-arm64":                     "e928fa64061ddb5144d93df30fe48f3451231b0e77ea5ade684cb7b53037cc66",
		"Cosign/darwin-arm64":                     "5cf948c2f4dfe59687bdd0b8523709067383e03982cc543475c8a7dc70e92a76",
		"Cosign/linux-amd64":                      "4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71",
		"Cosign/linux-arm64":                      "c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a",
		"Docker Compose/darwin-arm64":             "998735c9b6fe68a4f05895e6ea73d71ad06f9fc7046383ad89e47346781b6af5",
		"Docker Compose/linux-amd64":              "db1889184726840f75c4f9c001048430d4f25b3be3cb084d3ddd762bc0aed576",
		"Docker Compose/linux-arm64":              "732e3a84c1a0f67256ce80bc2598a24546b10ca05f9faa97efceb1171ece2ef7",
		"Hadolint/darwin-arm64":                   "5c09f3213f8e40406abe048233d985eebef336d4a6a20021be47fadb6cf480a2",
		"Hadolint/linux-amd64":                    "c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507",
		"Hadolint/linux-arm64":                    "f6198ef8090f404dbb771abfee086eb8c48ac177f30da7fd3510aca35b344b5d",
		"Helm/darwin-arm64":                       "d3870437e1e95b67f8edbde964156c84a26503f560821d40c542441658934fba",
		"Helm/linux-amd64":                        "86584a54def73570558f66f5111cc53dfed56689637ae32c1201205d494f54fb",
		"Helm/linux-arm64":                        "31c5794dd55c66a51e6b7d2e2ac7a114ae8b1de41ff1d9ba51748ac973b06a08",
		"Kyverno controller and CLI/darwin-arm64": "2cf5febbedaafca5d3c7819925a49f9723bf4c3337a1327b6f72970480af385a",
		"Kyverno controller and CLI/linux-amd64":  "b38228f367fc0fdc2b08f4c83ea50ac5f16c60ff8d62d76a66157c33c47b70ae",
		"Kyverno controller and CLI/linux-arm64":  "d78fecd183e1e6749c653fdb744c88d065e6737ec6856c97c4efac84bec54554",
		"OpenTofu/darwin-arm64":                   "f958ec5e511063be9feb180ca015a4cb7977566a9cf6a8550bba8c2a9b5aba74",
		"OpenTofu/linux-amd64":                    "50a6106fa4de523d09c87af85f3db1dd47535fc005727fdca6852146476b88ec",
		"OpenTofu/linux-arm64":                    "9bd0228a81bcd0c88f7045c74378f45a815779f19897191dff7d9efba9976b9e",
		"Syft/darwin-arm64":                       "014d561b6d13059124155f74a6c5a9a99501f5e209313638dd884f39eb418ee6",
		"Syft/linux-amd64":                        "caeedb81fb0491615f1ebd1761e4145d41ee86dd2cc7bf80669f9f5ad9d6133d",
		"Syft/linux-arm64":                        "c46d5e4c28e12aa4c5becfaa343ef1c7f89045b6b895f2c21d471c62db09c706",
		"Trivy/darwin-arm64":                      "1caada5e0e2091909357c7525d3aa76f4b660b13821bc143b190c7483e31cc11",
		"Trivy/linux-amd64":                       "2ae6fe3ee734b7fdf11335663e18c75ea12dccc76062f09f164a3b0f8be4371a",
		"Trivy/linux-arm64":                       "b94ce1976bbf3c15b514b605ee88be7c6d94a29be2302847ff01cb794d47aad5",
		"golang-migrate/darwin-arm64":             "d66f87e41eb6beda9328f0ef99a34c1c51411a0663a782111fb519f3652506c2",
		"golang-migrate/linux-amd64":              "b1e13121d4178b7804a9fb29dca62d57b732390f7e5ae33f2cd65e9b192e1bd4",
		"golang-migrate/linux-arm64":              "03ea70d9ba535b68fe03602120d1856a567cd0fa2fbca3748ba8070e9d4b8f60",
		// GitHub asset digest == publisher checksums file == downloaded bytes (2026-10-01).
		"gosec/darwin-arm64":    "7ab6a92c1983b7cb9df12b3ac20fb270afa43cfa12a143c354edae3109c763e5",
		"gosec/linux-amd64":     "6431b119741c1f4a50fdfcf94e782e16b9e642afc8c7fa9b5d39d48bf3003095",
		"gosec/linux-arm64":     "c71244ec8d37488fd479d0d26990968fee03ece48b305d8224ac0c1ebd66e87c",
		"gitleaks/darwin-arm64": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
		"gitleaks/linux-amd64":  "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
		"gitleaks/linux-arm64":  "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
	}
	for _, line := range strings.Split(checksumLock, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields) > 8 || !checksum.MatchString(fields[len(fields)-2]) {
			problems = append(problems, "ci/checksums.lock: malformed or unverified checksum "+line)
			continue
		}
		name := strings.Join(fields[:len(fields)-4], " ")
		version, platform, sha, source := fields[len(fields)-4], fields[len(fields)-3], fields[len(fields)-2], fields[len(fields)-1]
		if publishers[name] == "" {
			problems = append(problems, "ci/checksums.lock: unapproved "+name)
			continue
		}
		key := name + "/" + platform
		if seenChecksums[key] {
			problems = append(problems, "ci/checksums.lock: duplicate "+key)
		}
		seenChecksums[key] = true
		if platform != "darwin-arm64" && platform != "linux-amd64" && platform != "linux-arm64" {
			problems = append(problems, "ci/checksums.lock: unapproved platform "+key)
		}
		trusted := source == publishers[name]
		if name == "kind" {
			trusted = source == publishers[name]+"kind-"+platform+".sha256sum"
		} else if name == "kubeconform" {
			trusted = source == publishers[name]+"CHECKSUMS"
		} else if name == "Helm" {
			trusted = source == publishers[name]+platform+".tar.gz.sha256"
		}
		if !trusted {
			problems = append(problems, "ci/checksums.lock: untrusted publisher for "+key)
		}
		if pinned, ok := verified[key]; !ok || pinned != sha {
			problems = append(problems, "ci/checksums.lock: unverified checksum for "+key)
		}
		compare(name, versions[name], version, "ci/checksums.lock")
		entries = append(entries, Entry{Component: key, Expected: sha, Actual: "not_downloaded_by_validator", Source: source, SHA256: sha, Status: "unverified_binary"})
	}
	for tool, name := range toolNames {
		if tools[tool] == "" || name == "pnpm" {
			continue
		}
		for _, platform := range []string{"darwin-arm64", "linux-amd64", "linux-arm64"} {
			if !seenChecksums[name+"/"+platform] {
				problems = append(problems, "ci/checksums.lock: missing "+name+"/"+platform)
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Source == entries[j].Source {
			return entries[i].Component < entries[j].Component
		}
		return entries[i].Source < entries[j].Source
	})
	if len(problems) != 0 {
		sort.Strings(problems)
		return entries, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return entries, nil
}

// the one Python image of the repository and
// LangGraph, for the local demo agent image only. The contract names the image (tag and index
// digest), the interpreter version and the LangGraph version; these three files materialize them.
const (
	demoAgentImage        = "Python runtime"
	demoAgentPython       = "Python"
	demoAgentFramework    = "LangGraph"
	demoAgentDockerfile   = "deploy/local/Dockerfile.demo-agent"
	demoAgentRequirements = "examples/attach-langgraph/requirements.in"
	demoAgentLock         = "examples/attach-langgraph/requirements.lock"
)

var (
	demoAgentFromLine    = regexp.MustCompile(`(?i)^\s*FROM\s`)
	demoAgentFrom        = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+([a-z][a-z0-9_.-]*))?\s*$`)
	demoAgentCopyFrom    = regexp.MustCompile(`(?i)^\s*(?:COPY|ADD)\s(?:.*\s)?--from=(\S+)`)
	demoAgentMountFrom   = regexp.MustCompile(`(?i)^\s*RUN\s(?:.*\s)?--mount=(?:[^\s,]*,)*from=([^\s,]+)`)
	demoAgentPythonTag   = regexp.MustCompile(`^docker\.io/library/python:([0-9]+\.[0-9]+\.[0-9]+)-slim-[a-z]+@sha256:[a-f0-9]{64}$`)
	demoAgentRequirement = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*)==([0-9][A-Za-z0-9.!+_-]*)((?: --hash=sha256:[a-f0-9]{64})*)$`)
	demoAgentPipOption   = regexp.MustCompile(`(^|\s)-{1,2}[A-Za-z]`)
)

// validateDemoAgent checks the demo agent's Dockerfile, requirements.in and hashed lock against
// the contract: every external FROM is the approved Python image, the single requirement is
// LangGraph at the contract's version, and the lock was made in that image and holds only exact,
// hashed requirements with no pip option (an index URL, an editable or VCS install, a nested file).
func validateDemoAgent(read func(string) string, compare func(name, expected, actual, source string), versions, images map[string]string) []string {
	var problems []string
	stages, external := map[string]bool{}, 0
	approvedRef := map[string]bool{}
	for _, ref := range images {
		approvedRef[ref] = true
	}
	for _, line := range strings.Split(read(demoAgentDockerfile), "\n") {
		line = strings.TrimRight(line, "\r")
		if !demoAgentFromLine.MatchString(line) {
			// COPY --from and RUN --mount=from name a stage or an image: it must be a stage declared
			// above or an image pinned in deploy/images.lock.
			for _, re := range []*regexp.Regexp{demoAgentCopyFrom, demoAgentMountFrom} {
				if from := re.FindStringSubmatch(line); from != nil && !stages[strings.ToLower(from[1])] && !approvedRef[from[1]] {
					problems = append(problems, demoAgentDockerfile+": --from names neither a stage declared above nor a pinned image: "+from[1])
				}
			}
			continue
		}
		match := demoAgentFrom.FindStringSubmatch(line)
		if match == nil {
			problems = append(problems, demoAgentDockerfile+": malformed FROM line "+strings.TrimSpace(line))
			continue
		}
		if !stages[strings.ToLower(match[1])] {
			external++
			compare(demoAgentImage, images[demoAgentImage], match[1], demoAgentDockerfile)
			tag := demoAgentPythonTag.FindStringSubmatch(match[1])
			actual := ""
			if tag != nil {
				actual = tag[1]
			}
			compare(demoAgentPython, versions[demoAgentPython], actual, demoAgentDockerfile)
		}
		if match[2] != "" {
			stages[strings.ToLower(match[2])] = true
		}
	}
	if external == 0 {
		problems = append(problems, demoAgentDockerfile+": no external base image")
	}
	var wanted []string
	for _, line := range strings.Split(read(demoAgentRequirements), "\n") {
		if line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0]); line != "" {
			wanted = append(wanted, line)
		}
	}
	if len(wanted) != 1 || !strings.HasPrefix(wanted[0], "langgraph==") {
		problems = append(problems, demoAgentRequirements+": expected exactly one requirement, langgraph==<version>")
	} else {
		compare(demoAgentFramework, versions[demoAgentFramework], strings.TrimPrefix(wanted[0], "langgraph=="), demoAgentRequirements)
	}
	lock := read(demoAgentLock)
	lockImage := ""
	seen := map[string]bool{}
	logical := ""
	for _, line := range strings.Split(lock, "\n") {
		if strings.HasPrefix(line, "#") {
			if logical != "" {
				// pip ends a continued requirement at a comment line: the hashes after it would be dropped.
				problems = append(problems, demoAgentLock+": comment inside a requirement")
			}
			if strings.HasPrefix(line, "# Image: ") {
				lockImage = strings.TrimPrefix(line, "# Image: ")
			}
			continue
		}
		if strings.Contains(line, "#") {
			problems = append(problems, demoAgentLock+": comment inside a requirement")
			continue
		}
		if strings.HasSuffix(line, "\\") {
			logical += strings.TrimSuffix(line, "\\")
			continue
		}
		logical = strings.Join(strings.Fields(logical+line), " ")
		if logical == "" {
			continue
		}
		match := demoAgentRequirement.FindStringSubmatch(logical)
		switch {
		case match == nil && demoAgentPipOption.MatchString(logical) && !strings.Contains(logical, "=="):
			problems = append(problems, demoAgentLock+": pip option not allowed: "+strings.Fields(logical)[0])
		case match == nil:
			problems = append(problems, demoAgentLock+": not an exact hashed requirement: "+strings.Fields(logical)[0])
		case match[3] == "":
			problems = append(problems, demoAgentLock+": requirement without a sha256 hash: "+match[1])
		case seen[match[1]]:
			problems = append(problems, demoAgentLock+": duplicate "+match[1])
		default:
			seen[match[1]] = true
			if match[1] == "langgraph" {
				compare(demoAgentFramework, versions[demoAgentFramework], match[2], demoAgentLock)
			}
		}
		logical = ""
	}
	if logical != "" {
		problems = append(problems, demoAgentLock+": unterminated requirement")
	}
	if !seen["langgraph"] {
		problems = append(problems, demoAgentLock+": missing langgraph")
	}
	compare(demoAgentImage, images[demoAgentImage], lockImage, demoAgentLock)
	return problems
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- CI-only tool; paths are VERSION_CHECK_HOME/ASSETS joined with compiled-in asset names or traversal-checked archive members
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyArtifact(path, expected string) (string, error) {
	actual, err := hashFile(path)
	if err != nil {
		return "", err
	}
	if actual != expected {
		return "", fmt.Errorf("checksum drift for %s: expected %s, got %s", path, expected, actual)
	}
	return actual, nil
}

var cliAssets = map[string][3]string{
	"Go":                         {"go1.27.5.darwin-arm64.tar.gz", "go1.27.5.linux-amd64.tar.gz", "go1.27.5.linux-arm64.tar.gz"},
	"Node.js":                    {"node-v24.21.0-darwin-arm64.tar.xz", "node-v24.21.0-linux-x64.tar.xz", "node-v24.21.0-linux-arm64.tar.xz"},
	"kind":                       {"kind-darwin-arm64", "kind-linux-amd64", "kind-linux-arm64"},
	"kubeconform":                {"kubeconform-darwin-arm64.tar.gz", "kubeconform-linux-amd64.tar.gz", "kubeconform-linux-arm64.tar.gz"},
	"Buf CLI":                    {"buf-Darwin-arm64.tar.gz", "buf-Linux-x86_64.tar.gz", "buf-Linux-aarch64.tar.gz"},
	"Cosign":                     {"cosign-darwin-arm64", "cosign-linux-amd64", "cosign-linux-arm64"},
	"Docker Compose":             {"docker-compose-darwin-aarch64", "docker-compose-linux-x86_64", "docker-compose-linux-aarch64"},
	"Hadolint":                   {"hadolint-macos-arm64", "hadolint-linux-x86_64", "hadolint-linux-arm64"},
	"Helm":                       {"helm-v4.3.0-darwin-arm64.tar.gz", "helm-v4.3.0-linux-amd64.tar.gz", "helm-v4.3.0-linux-arm64.tar.gz"},
	"Kyverno controller and CLI": {"kyverno-cli_v1.19.1_darwin_arm64.tar.gz", "kyverno-cli_v1.19.1_linux_x86_64.tar.gz", "kyverno-cli_v1.19.1_linux_arm64.tar.gz"},
	"OpenTofu":                   {"tofu_1.12.6_darwin_arm64.tar.gz", "tofu_1.12.6_linux_amd64.tar.gz", "tofu_1.12.6_linux_arm64.tar.gz"},
	"Syft":                       {"syft_1.52.0_darwin_arm64.tar.gz", "syft_1.52.0_linux_amd64.tar.gz", "syft_1.52.0_linux_arm64.tar.gz"},
	"Trivy":                      {"trivy_0.74.0_macOS-ARM64.tar.gz", "trivy_0.74.0_Linux-64bit.tar.gz", "trivy_0.74.0_Linux-ARM64.tar.gz"},
	"golang-migrate":             {"migrate.darwin-arm64.tar.gz", "migrate.linux-amd64.tar.gz", "migrate.linux-arm64.tar.gz"},
	"gosec":                      {"gosec_2.29.0_darwin_arm64.tar.gz", "gosec_2.29.0_linux_amd64.tar.gz", "gosec_2.29.0_linux_arm64.tar.gz"},
	"gitleaks":                   {"gitleaks_8.30.1_darwin_arm64.tar.gz", "gitleaks_8.30.1_linux_x64.tar.gz", "gitleaks_8.30.1_linux_arm64.tar.gz"},
}

func platformIndex(platform string) (int, error) {
	switch platform {
	case "darwin-arm64":
		return 0, nil
	case "linux-amd64":
		return 1, nil
	case "linux-arm64":
		return 2, nil
	default:
		return 0, fmt.Errorf("unsupported CLI platform %s", platform)
	}
}

func verifyDownloadedEntries(entries []Entry, directory, platform string) error {
	index, err := platformIndex(platform)
	if err != nil {
		return err
	}
	count := 0
	for i := range entries {
		if entries[i].Status != "unverified_binary" || !strings.HasSuffix(entries[i].Component, "/"+platform) {
			continue
		}
		name := strings.TrimSuffix(entries[i].Component, "/"+platform)
		asset, ok := cliAssets[name]
		if !ok {
			return fmt.Errorf("unknown CLI artifact %s", name)
		}
		actual, err := verifyArtifact(filepath.Join(directory, asset[index]), entries[i].Expected)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		entries[i].Actual, entries[i].Status = actual, "pass"
		count++
	}
	if count != len(cliAssets) {
		return fmt.Errorf("missing downloaded CLI artifacts: verified %d of %d", count, len(cliAssets))
	}
	return nil
}

func verifyProvisionedBinary(archive, member, executable string) error {
	var expected string
	if member == "" {
		value, err := hashFile(archive)
		if err != nil {
			return err
		}
		expected = value
	} else {
		option := "-xOzf"
		if strings.HasSuffix(archive, ".tar.xz") {
			option = "-xOJf"
		}
		cmd := exec.Command("tar", option, archive, member) // #nosec G204 G702 -- CI-only tool; no shell, fixed argv; archive/member are compiled-in asset names under VERSION_CHECK_ASSETS
		pipe, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, pipe)
		waitErr := cmd.Wait()
		if copyErr != nil {
			return copyErr
		}
		if waitErr != nil {
			return fmt.Errorf("extracting %s from %s: %w", member, archive, waitErr)
		}
		expected = hex.EncodeToString(h.Sum(nil))
	}
	actual, err := hashFile(executable)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("binary drift for %s: expected %s got %s", executable, expected, actual)
	}
	return nil
}

// Compare the entire extracted tree to the already checksum-verified archive,
// including compiler tools, Corepack, symlinks and unexpected leftover files.
func verifyExtractedTree(archive, directory, prefix string) error {
	file, err := os.Open(archive) // #nosec G304 G703 -- CI-only tool; archive is VERSION_CHECK_ASSETS joined with a compiled-in asset name
	if err != nil {
		return err
	}
	defer file.Close()
	var reader io.Reader
	var command *exec.Cmd
	if strings.HasSuffix(archive, ".tar.xz") {
		command = exec.Command("xz", "-dc", archive) // #nosec G204 G702 -- CI-only tool; no shell, fixed argv; archive is a compiled-in asset name under VERSION_CHECK_ASSETS
		reader, err = command.StdoutPipe()
		if err != nil {
			return err
		}
		if err := command.Start(); err != nil {
			return err
		}
	} else {
		gz, gzErr := gzip.NewReader(file)
		if gzErr != nil {
			return gzErr
		}
		defer gz.Close()
		reader = gz
	}
	err = compareTarTree(tar.NewReader(reader), directory, prefix)
	if command != nil {
		if err != nil {
			_ = command.Process.Kill()
		}
		waitErr := command.Wait()
		if err == nil {
			err = waitErr
		}
	}
	return err
}

func compareTarTree(reader *tar.Reader, directory, prefix string) error {
	seen := map[string]bool{".": true}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if header.Name == prefix || header.Name == prefix+"/" {
			continue
		}
		if !strings.HasPrefix(header.Name, prefix+"/") {
			return fmt.Errorf("archive path outside %s: %s", prefix, header.Name)
		}
		name := filepath.Clean(strings.TrimPrefix(header.Name, prefix+"/"))
		if name == "." || name == ".." || filepath.IsAbs(name) || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path: %s", header.Name)
		}
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			seen[parent] = true
		}
		seen[name] = true
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path) // #nosec G703 -- name is rejected above if absolute, '..' or outside prefix; joined under VERSION_CHECK_HOME
		if err != nil {
			return fmt.Errorf("missing extracted file %s: %w", path, err)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if !info.IsDir() {
				return fmt.Errorf("archive directory drift: %s", path)
			}
		case tar.TypeReg, tar.TypeRegA:
			if !info.Mode().IsRegular() || info.Size() != header.Size {
				return fmt.Errorf("archive file drift: %s", path)
			}
			h := sha256.New()
			if _, err := io.Copy(h, reader); err != nil {
				return err
			}
			actual, err := hashFile(path)
			if err != nil {
				return err
			}
			if actual != hex.EncodeToString(h.Sum(nil)) {
				return fmt.Errorf("archive file drift: %s", path)
			}
		case tar.TypeSymlink:
			link, err := os.Readlink(path)
			if err != nil || link != header.Linkname {
				return fmt.Errorf("archive symlink drift: %s", path)
			}
		default:
			return fmt.Errorf("unsupported archive member %s (type %d)", header.Name, header.Typeflag)
		}
	}
	return filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error { // #nosec G703 -- directory is VERSION_CHECK_HOME joined with a fixed name (go/node)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		if !seen[name] {
			return fmt.Errorf("unexpected extracted file: %s", path)
		}
		return nil
	})
}

func requireToolPath(name, expected string) error {
	actual, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	if filepath.Clean(actual) != filepath.Clean(expected) {
		return fmt.Errorf("PATH substitution for %s: expected %s got %s", name, expected, actual)
	}
	return nil
}

func verifyProvisionedEntries(assets, home, platform string) error {
	index, err := platformIndex(platform)
	if err != nil {
		return err
	}
	if home == "" {
		return fmt.Errorf("VERSION_CHECK_HOME must point to isolated provisioned executables")
	}
	type executable struct {
		name    string
		members [3]string
		path    string
	}
	items := []executable{
		{"Go", [3]string{"go/bin/go", "go/bin/go", "go/bin/go"}, "go/bin/go"},
		{"Node.js", [3]string{"node-v24.21.0-darwin-arm64/bin/node", "node-v24.21.0-linux-x64/bin/node", "node-v24.21.0-linux-arm64/bin/node"}, "node/bin/node"},
		{"kind", [3]string{}, "bin/kind"},
		{"kubeconform", [3]string{"kubeconform", "kubeconform", "kubeconform"}, "bin/kubeconform"},
		{"Buf CLI", [3]string{"buf/bin/buf", "buf/bin/buf", "buf/bin/buf"}, "bin/buf"},
		{"Cosign", [3]string{}, "bin/cosign"},
		{"Docker Compose", [3]string{}, "bin/docker-compose"},
		{"Hadolint", [3]string{}, "bin/hadolint"},
		{"Helm", [3]string{"darwin-arm64/helm", "linux-amd64/helm", "linux-arm64/helm"}, "bin/helm"},
		{"Kyverno controller and CLI", [3]string{"kyverno", "kyverno", "kyverno"}, "bin/kyverno"},
		{"OpenTofu", [3]string{"tofu", "tofu", "tofu"}, "bin/tofu"},
		{"Syft", [3]string{"syft", "syft", "syft"}, "bin/syft"},
		{"Trivy", [3]string{"trivy", "trivy", "trivy"}, "bin/trivy"},
		{"golang-migrate", [3]string{"migrate", "migrate", "migrate"}, "bin/migrate"},
		{"gosec", [3]string{"gosec", "gosec", "gosec"}, "bin/gosec"},
		{"gitleaks", [3]string{"gitleaks", "gitleaks", "gitleaks"}, "bin/gitleaks"},
	}
	for _, item := range items {
		if err := verifyProvisionedBinary(filepath.Join(assets, cliAssets[item.name][index]), item.members[index], filepath.Join(home, item.path)); err != nil {
			return err
		}
	}
	goAsset := cliAssets["Go"][index]
	if err := verifyExtractedTree(filepath.Join(assets, goAsset), filepath.Join(home, "go"), "go"); err != nil {
		return fmt.Errorf("Go tree drift: %w", err)
	}
	nodeAsset := cliAssets["Node.js"][index]
	nodePrefix := strings.TrimSuffix(strings.TrimSuffix(nodeAsset, ".tar.xz"), ".tar.gz")
	if err := verifyExtractedTree(filepath.Join(assets, nodeAsset), filepath.Join(home, "node"), nodePrefix); err != nil {
		return fmt.Errorf("Node tree drift: %w", err)
	}
	return nil
}

func verifyImageManifest(ref string, manifest []byte) (string, error) {
	if !digest.MatchString(ref) || len(manifest) == 0 {
		return "", fmt.Errorf("invalid image digest reference or empty manifest: %s", ref)
	}
	sum := sha256.Sum256(manifest)
	actual := hex.EncodeToString(sum[:])
	if actual != ref[len(ref)-64:] {
		return "", fmt.Errorf("image digest drift for %s: got %s", ref, actual)
	}
	return actual, nil
}
