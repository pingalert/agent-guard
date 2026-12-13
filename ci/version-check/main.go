package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
)

func main() {
	contractPath := flag.String("contract", toolchainpin.Path, "toolchain pin file")
	reportPath := flag.String("report", "", "optional JSON evidence destination")
	nodeIndexPath := flag.String("node-index-json", "", "verify a raw publisher Node OCI index and exit")
	goIndexPath := flag.String("go-index-json", "", "verify a raw publisher Go OCI index and exit")
	flag.Parse()
	if *goIndexPath != "" {
		var data []byte
		var err error
		if *goIndexPath == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(*goIndexPath)
		}
		if err != nil {
			fail(err)
		}
		if err := verifyGoBuilderIndex(data); err != nil {
			fail(err)
		}
		fmt.Println("official Go OCI index: linux/amd64 and linux/arm64/v8 verified")
		return
	}
	if *nodeIndexPath != "" {
		var data []byte
		var err error
		if *nodeIndexPath == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(*nodeIndexPath)
		}
		if err != nil {
			fail(err)
		}
		if err := verifyNodeImageIndex(data); err != nil {
			fail(err)
		}
		fmt.Println("official Node OCI index: linux/amd64 and linux/arm64/v8 verified")
		return
	}
	if *reportPath != "" {
		// A stale provisional report must not survive a failing verification run.
		if err := os.Remove(*reportPath); err != nil && !os.IsNotExist(err) {
			fail(err)
		}
	}
	root, err := os.Getwd()
	if err != nil {
		fail(err)
	}
	*contractPath = contractFlag(*contractPath, os.Stderr)
	entries, err := Validate(root, *contractPath)
	if err != nil {
		fail(err)
	}
	assets := os.Getenv("VERSION_CHECK_ASSETS")
	if assets == "" {
		fail(fmt.Errorf("VERSION_CHECK_ASSETS must point to publisher-verified CLI downloads"))
	}
	if err := verifyDownloadedEntries(entries, assets, runtime.GOOS+"-"+runtime.GOARCH); err != nil {
		fail(err)
	}
	if err := verifyProvisionedEntries(assets, os.Getenv("VERSION_CHECK_HOME"), runtime.GOOS+"-"+runtime.GOARCH); err != nil {
		fail(err)
	}
	home := os.Getenv("VERSION_CHECK_HOME")
	paths := map[string]string{
		"go": "go/bin/go", "node": "node/bin/node", "corepack": "node/bin/corepack",
		"helm": "bin/helm", "kind": "bin/kind", "buf": "bin/buf", "kubeconform": "bin/kubeconform",
		"cosign": "bin/cosign", "docker-compose": "bin/docker-compose", "hadolint": "bin/hadolint",
		"kyverno": "bin/kyverno", "tofu": "bin/tofu", "syft": "bin/syft", "trivy": "bin/trivy", "migrate": "bin/migrate",
		"gosec": "bin/gosec", "gitleaks": "bin/gitleaks",
	}
	for name, path := range paths {
		if err := requireToolPath(name, filepath.Join(home, path)); err != nil {
			fail(err)
		}
	}
	versions, images, sourceIdentity, err := contract(*contractPath)
	if err != nil {
		fail(err)
	}
	observed := map[string]string{"go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH}
	if observed["go"] != "go"+versions["Go"] {
		fail(fmt.Errorf("running Go version drift: %s", observed["go"]))
	}
	type probe struct {
		binary  string
		args    []string
		version string
	}
	probes := map[string]probe{
		"node":           {"node", []string{"--version"}, versions["Node.js"]},
		"pnpm":           {"corepack", []string{"pnpm", "--version"}, versions["pnpm"]},
		"helm":           {"helm", []string{"version", "--short"}, versions["Helm"]},
		"kind":           {"kind", []string{"version"}, versions["kind"]},
		"buf":            {"buf", []string{"--version"}, versions["Buf CLI"]},
		"kubeconform":    {"kubeconform", []string{"-v"}, versions["kubeconform"]},
		"cosign":         {"cosign", []string{"version"}, versions["Cosign"]},
		"docker-compose": {"docker-compose", []string{"version", "--short"}, versions["Docker Compose"]},
		"hadolint":       {"hadolint", []string{"--version"}, versions["Hadolint"]},
		"kyverno":        {"kyverno", []string{"version"}, versions["Kyverno controller and CLI"]},
		"tofu":           {"tofu", []string{"version"}, versions["OpenTofu"]},
		"syft":           {"syft", []string{"version"}, versions["Syft"]},
		"trivy":          {"trivy", []string{"version"}, versions["Trivy"]},
		"migrate":        {"migrate", []string{"-version"}, versions["golang-migrate"]},
		"gosec":          {"gosec", []string{"-version"}, versions["gosec"]},
		"gitleaks":       {"gitleaks", []string{"version"}, versions["gitleaks"]},
	}
	for name, spec := range probes {
		version, err := probeTool(spec.binary, spec.args, spec.version)
		if err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
		observed[name] = version
	}
	report, err := composeReport(root, entries, versions, images, sourceIdentity, observed, resolveImage)
	if err != nil {
		fail(err)
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fail(err)
	}
	if *reportPath != "" {
		if err := os.MkdirAll(filepath.Dir(*reportPath), 0755); err != nil { // #nosec G301 -- CI-only tool; report directory holds published gate evidence, not secrets
			fail(err)
		}
		if err := os.WriteFile(*reportPath, append(data, '\n'), 0644); err != nil { // #nosec G306 -- CI-only tool; the report is published gate evidence committed to git, not a secret
			fail(err)
		}
	} else {
		fmt.Println(string(data))
	}
}

// contractFlag returns the contract file to read for a --contract value. A value ending in .md names the retired
// markdown contract, which this tool no longer parses: it reads the toolchain pin file instead and says so on stderr.
func contractFlag(value string, stderr io.Writer) string {
	if strings.HasSuffix(value, ".md") {
		fmt.Fprintln(stderr, "version-check: --contract", value, "is a markdown document; reading", toolchainpin.Path, "instead")
		return toolchainpin.Path
	}
	return value
}

func verifyGoBuilderIndex(data []byte) error {
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS, Architecture, Variant string
			} `json:"platform"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(data, &index); err != nil {
		return fmt.Errorf("Go OCI index JSON: %w", err)
	}
	if index.SchemaVersion != 2 || index.MediaType != "application/vnd.oci.image.index.v1+json" {
		return fmt.Errorf("Go OCI index schema or media type mismatch")
	}
	want := map[string]struct{ digest, variant string }{
		"amd64": {"sha256:6fe2543c0b54c17b8b2f76b53fa15c6b4136bcf5bbb2f3f142546d688ca39ae8", ""},
		"arm64": {"sha256:415670ab4a30986227548917c70397d4197aaed50dd7d0e79a2bb29803b1ac1d", "v8"},
	}
	seen := map[string]bool{}
	for _, manifest := range index.Manifests {
		if manifest.Platform.OS != "linux" {
			continue
		}
		arch := manifest.Platform.Architecture
		expected, required := want[arch]
		if !required {
			continue
		}
		if seen[arch] || manifest.Digest != expected.digest || manifest.Platform.Variant != expected.variant ||
			manifest.Annotations["org.opencontainers.image.source"] != "https://github.com/docker-library/golang.git#6a281cfd65917e30ce60ab1398cf98e1e661c124:1.27/trixie" ||
			manifest.Annotations["org.opencontainers.image.revision"] != "6a281cfd65917e30ce60ab1398cf98e1e661c124" ||
			manifest.Annotations["org.opencontainers.image.version"] != "1.27.5-trixie" {
			return fmt.Errorf("Go OCI index %s manifest identity mismatch", arch)
		}
		seen[arch] = true
	}
	if !seen["amd64"] || !seen["arm64"] {
		return fmt.Errorf("Go OCI index missing required Linux platform")
	}
	return nil
}

func verifyNodeImageIndex(data []byte) error {
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(data, &index); err != nil {
		return fmt.Errorf("Node OCI index JSON: %w", err)
	}
	if index.SchemaVersion != 2 || index.MediaType != "application/vnd.oci.image.index.v1+json" {
		return fmt.Errorf("Node OCI index schema or media type mismatch")
	}
	const source = "https://github.com/nodejs/docker-node.git#93a7bafc324a85ac1ee461604cff87cffacb6d7a:24/bookworm"
	want := map[string]struct{ digest, variant string }{
		"amd64": {"sha256:5a750d3be5e5c80275f8c9a5367c3aed99c2875656590c8d0701c7ee687f5f0a", ""},
		"arm64": {"sha256:91882e0e5959240d4413fc42c180022bbdd09c5491e00e75faa6c100d8d7751b", "v8"},
	}
	seen := map[string]bool{}
	for _, manifest := range index.Manifests {
		if manifest.Platform.OS != "linux" {
			continue
		}
		expected, required := want[manifest.Platform.Architecture]
		if !required {
			continue
		}
		arch := manifest.Platform.Architecture
		if seen[arch] || manifest.Digest != expected.digest || manifest.Platform.Variant != expected.variant ||
			manifest.Annotations["org.opencontainers.image.source"] != source ||
			manifest.Annotations["org.opencontainers.image.revision"] != "93a7bafc324a85ac1ee461604cff87cffacb6d7a" ||
			manifest.Annotations["org.opencontainers.image.version"] != "24" {
			return fmt.Errorf("Node OCI index %s manifest identity mismatch", arch)
		}
		seen[arch] = true
	}
	if !seen["amd64"] || !seen["arm64"] {
		return fmt.Errorf("Node OCI index missing required Linux platform")
	}
	return nil
}

var contractFiles = []string{".nvmrc", ".tool-versions", "ci/checksums.lock", "deploy/images.lock", demoAgentDockerfile, toolchainpin.Path, demoAgentRequirements, demoAgentLock, "go.mod", "package.json", "pnpm-lock.yaml"}
var implementationFiles = []string{".github/workflows/ci.yml", "Makefile", "ci/version-check/contract.go", "ci/version-check/contract_test.go", "ci/version-check/main.go", "scripts/provision_toolchain.sh", "scripts/test_k8s_compat.sh"}

type FileBinding struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	HEADBlob    string `json:"head_blob,omitempty"`
	WorkingBlob string `json:"working_blob"`
	Status      string `json:"status"`
}

type VersionReport struct {
	Commit               string            `json:"commit"`
	GeneratedAt          string            `json:"generated_at"`
	Environment          string            `json:"environment"`
	Producer             string            `json:"producer"`
	AcceptanceDecision   string            `json:"acceptance_decision"`
	ImplementationStatus string            `json:"implementation_status"`
	VerificationScope    string            `json:"verification_scope"`
	GateStatus           string            `json:"gate_status"`
	SourceFixture        map[string]string `json:"source_fixture_identity"`
	SourceVerification   string            `json:"source_verification"`
	ExternalImages       []string          `json:"external_images_resolved"`
	ExternalImageCount   int               `json:"external_images_count"`
	ObservedTools        map[string]string `json:"observed_tools"`
	Entries              []Entry           `json:"entries"`
	Hashes               map[string]string `json:"hashes"`
	SourceFiles          []FileBinding     `json:"source_files"`
}

// Check byte identity against the named commit, not merely Git's index or a
// clean status. Unrelated task status and evidence files may remain untracked.
func collectFileEvidence(root, commit string) (map[string]string, []FileBinding, bool, error) {
	paths := append(append([]string{}, contractFiles...), implementationFiles...)
	sort.Strings(paths)
	hashes := make(map[string]string, len(paths))
	files := make([]FileBinding, 0, len(paths))
	bound := true
	for _, name := range paths {
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, nil, false, fmt.Errorf("%s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, false, fmt.Errorf("%s: expected regular source file", name)
		}
		sha, err := hashFile(path)
		if err != nil {
			return nil, nil, false, err
		}
		blob, err := exec.Command("git", "-C", root, "hash-object", "--no-filters", "--", name).Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell; name is a contract-listed repo path
		if err != nil {
			return nil, nil, false, fmt.Errorf("git hash-object %s: %w", name, err)
		}
		entry := FileBinding{Path: name, SHA256: sha, WorkingBlob: strings.TrimSpace(string(blob)), Status: "untracked"}
		listed, err := exec.Command("git", "-C", root, "ls-tree", "-r", commit, "--", name).Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell; commit is from git rev-parse HEAD
		if err != nil {
			return nil, nil, false, fmt.Errorf("git ls-tree %s: %w", name, err)
		}
		if len(listed) != 0 {
			fields := strings.Fields(string(listed))
			if len(fields) != 4 || fields[1] != "blob" || fields[3] != name {
				return nil, nil, false, fmt.Errorf("unexpected HEAD entry for %s: %q", name, listed)
			}
			entry.HEADBlob = fields[2]
			entry.Status = "modified"
			if entry.HEADBlob == entry.WorkingBlob {
				entry.Status = "committed_match"
			}
		}
		if entry.Status != "committed_match" {
			bound = false
		}
		hashes[name] = sha
		files = append(files, entry)
	}
	return hashes, files, bound, nil
}

func composeReport(root string, entries []Entry, versions, images, sourceIdentity, observed map[string]string, resolver func(string) (string, error)) (VersionReport, error) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if claimed := observed["platform"]; claimed != "" && claimed != platform {
		return VersionReport{}, fmt.Errorf("observed platform %s differs from actual runtime %s", claimed, platform)
	}
	observed["platform"] = platform
	commit, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output() // #nosec G204 -- CI-only tool; fixed git argv, no shell
	if err != nil {
		return VersionReport{}, err
	}
	commitID := strings.TrimSpace(string(commit))
	hashes, files, bound, err := collectFileEvidence(root, commitID)
	if err != nil {
		return VersionReport{}, err
	}
	allImages := make(map[string]string, len(images)+1)
	for name, ref := range images {
		allImages[name] = ref
	}
	allImages["kind node image"] = versions["kind node image"]
	names := make([]string, 0, len(allImages))
	for name := range allImages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ref := allImages[name]
		actual, err := resolver(ref)
		if err != nil {
			return VersionReport{}, fmt.Errorf("%s: %w", name, err)
		}
		if !digest.MatchString(ref) || actual != ref[len(ref)-64:] {
			return VersionReport{}, fmt.Errorf("%s: image digest drift for %s", name, ref)
		}
		entries = append(entries, Entry{Component: name, Expected: ref[len(ref)-64:], Actual: actual, Source: "official registry digest-qualified manifest", SHA256: actual, Status: "pass"})
	}
	// The kind node image is external; the source-built MinIO fixture is not.
	status, err := gateStatusAfterImages(len(names), len(allImages))
	if err != nil {
		return VersionReport{}, err
	}
	implementationStatus, acceptance := "commit_bound", "pending_qa_review"
	if !bound {
		implementationStatus, acceptance = "provisional_uncommitted", "provisional_uncommitted"
		status = "provisional_uncommitted_" + status
	}
	return VersionReport{
		Commit: commitID, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Environment: platform,
		Producer: "ci/version-check", AcceptanceDecision: acceptance, ImplementationStatus: implementationStatus,
		VerificationScope: "manifest_cli_bytes_external_registry_and_pinned_source_identity_only", GateStatus: status,
		SourceFixture: sourceIdentity, SourceVerification: "pinned_contract_identity_only_not_upstream_build_or_smoke_verified",
		ExternalImages: names, ExternalImageCount: len(names), ObservedTools: observed, Entries: entries, Hashes: hashes, SourceFiles: files,
	}, nil
}

func probeTool(binary string, args []string, version string) (string, error) {
	output, err := exec.Command(binary, args...).CombinedOutput() // #nosec G204 -- CI-only tool; binary and args are the compiled-in version probes for pinned tools; no shell
	if err != nil {
		return "", fmt.Errorf("version probe failed: %w: %s", err, output)
	}
	actual := strings.TrimSpace(string(output))
	const semver = `(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)`
	pattern := ""
	label := ""
	switch filepath.Base(binary) {
	case "node", "kubeconform":
		pattern = `^v(` + semver + `)$`
	case "corepack":
		if len(args) != 2 || args[0] != "pnpm" || args[1] != "--version" {
			return "", fmt.Errorf("unapproved corepack version probe: %v", args)
		}
		fallthrough
	case "buf", "docker-compose", "migrate", "gitleaks":
		pattern = `^(` + semver + `)$`
	case "helm":
		pattern = `^v(` + semver + `)(?:\+g[0-9a-f]{7,40})?$`
	case "kind":
		pattern = `^kind v(` + semver + `) go` + semver + ` ` + regexp.QuoteMeta(runtime.GOOS+"/"+runtime.GOARCH) + `$`
	case "hadolint":
		pattern = `^Haskell Dockerfile Linter (` + semver + `)$`
	case "tofu":
		pattern = `^OpenTofu v(` + semver + `)\non ` + regexp.QuoteMeta(runtime.GOOS+"_"+runtime.GOARCH) + `$`
	case "cosign":
		label = "GitVersion:"
		pattern = `(?m)^GitVersion:[ \t]+v(` + semver + `)[ \t]*$`
	case "kyverno", "syft", "trivy", "gosec":
		label = "Version:"
		pattern = `(?m)^Version:[ \t]+(` + semver + `)[ \t]*$`
	default:
		return "", fmt.Errorf("unapproved version probe: %s", binary)
	}
	matches := regexp.MustCompile(pattern).FindAllStringSubmatch(actual, -1)
	if version == "" || len(matches) != 1 || matches[0][1] != version || (label != "" && len(regexp.MustCompile(`(?m)^`+label).FindAllStringIndex(actual, -1)) != 1) {
		return "", fmt.Errorf("version drift: expected %s, got %q", version, actual)
	}
	return actual, nil
}

func gateStatusAfterImages(resolved, required int) (string, error) {
	if required == 0 || resolved != required {
		return "", fmt.Errorf("image resolution incomplete: %d of %d", resolved, required)
	}
	return "incomplete_pending_source_fixture_execution_chart_conformance_and_qa_review", nil
}
func fail(err error) { fmt.Fprintln(os.Stderr, "version-check:", err); os.Exit(1) }

func resolveImage(ref string) (string, error) {
	if !digest.MatchString(ref) {
		return "", fmt.Errorf("image lacks digest: %s", ref)
	}
	command := exec.Command("docker", "buildx", "imagetools", "inspect", "--raw", ref) // #nosec G204 -- CI-only tool; fixed docker argv, no shell; ref is a contract image pin
	manifest, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("registry resolution failed for %s: %w", ref, err)
	}
	return verifyImageManifest(ref, manifest)
}
