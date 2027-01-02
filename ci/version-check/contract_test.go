package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
)

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{toolchainpin.Path, ".tool-versions", ".nvmrc", "go.mod", "package.json", "pnpm-lock.yaml", "deploy/images.lock", "ci/checksums.lock",
		demoAgentDockerfile, demoAgentRequirements, demoAgentLock} {
		value, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, value, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestProvisionedBinaryRejectsModifiedExecutable(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "buf")
	archive := filepath.Join(dir, "buf.tar.gz")
	if err := os.WriteFile(file, []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("tar", "-czf", archive, "-C", dir, "buf").CombinedOutput(); err != nil {
		t.Fatalf("archive: %v %s", err, output)
	}
	if err := verifyProvisionedBinary(archive, "buf", file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("modified"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := verifyProvisionedBinary(archive, "buf", file); err == nil || !strings.Contains(err.Error(), "binary drift") {
		t.Fatalf("modified executable accepted: %v", err)
	}
}

func TestExtractedTreeRejectsTamperedCompilerAndCorepack(t *testing.T) {
	for _, test := range []struct {
		name, prefix, suffix, main, companion, create, extract string
	}{
		{"Go compiler", "go", ".tar.gz", "bin/go", "pkg/tool/darwin_arm64/compile", "-czf", "-xzf"},
		{"Node Corepack xz", "node-v24.21.0-darwin-arm64", ".tar.xz", "bin/node", "lib/node_modules/corepack/dist/corepack.js", "-cJf", "-xJf"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			original := filepath.Join(root, "original", test.prefix)
			installed := filepath.Join(root, "installed")
			for _, path := range []string{filepath.Join(original, filepath.Dir(test.main)), filepath.Join(original, filepath.Dir(test.companion)), installed} {
				if err := os.MkdirAll(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(original, test.main), []byte("verified executable"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(original, test.companion), []byte("verified companion"), 0644); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(root, test.prefix+test.suffix)
			create := exec.Command("tar", test.create, archive, "-C", filepath.Join(root, "original"), test.prefix)
			create.Env = append(os.Environ(), "COPYFILE_DISABLE=1")
			if output, err := create.CombinedOutput(); err != nil {
				t.Fatalf("archive: %v %s", err, output)
			}
			if output, err := exec.Command("tar", test.extract, archive, "-C", installed, "--strip-components=1").CombinedOutput(); err != nil {
				t.Fatalf("extract: %v %s", err, output)
			}
			if err := verifyExtractedTree(archive, installed, test.prefix); err != nil {
				t.Fatalf("untampered tree rejected: %v", err)
			}
			if err := verifyProvisionedBinary(archive, test.prefix+"/"+test.main, filepath.Join(installed, test.main)); err != nil {
				t.Fatalf("untampered main executable rejected: %v", err)
			}
			if err := os.WriteFile(filepath.Join(installed, test.companion), []byte("tampered companion"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := verifyProvisionedBinary(archive, test.prefix+"/"+test.main, filepath.Join(installed, test.main)); err != nil {
				t.Fatalf("main-only check should not detect companion tamper: %v", err)
			}
			if err := verifyExtractedTree(archive, installed, test.prefix); err == nil || !strings.Contains(err.Error(), test.companion) {
				t.Fatalf("tampered %s accepted or wrong failure: %v", test.companion, err)
			}
		})
	}
}

func TestToolPathRejectsPATHSubstitution(t *testing.T) {
	root := t.TempDir()
	approved := filepath.Join(root, "approved", "bin")
	attacker := filepath.Join(root, "attacker")
	for _, dir := range []string{approved, attacker} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{approved, attacker} {
		if err := os.WriteFile(filepath.Join(dir, "node"), []byte("#!/bin/sh\necho v24.21.0\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", attacker+":"+approved+":"+os.Getenv("PATH"))
	if err := requireToolPath("node", filepath.Join(approved, "node")); err == nil {
		t.Fatal("PATH substituted same-version node accepted")
	}
	t.Setenv("PATH", approved+":"+attacker+":"+os.Getenv("PATH"))
	if err := requireToolPath("node", filepath.Join(approved, "node")); err != nil {
		t.Fatal(err)
	}
}

func TestProvisioningRefusesExistingExtractionTree(t *testing.T) {
	home := t.TempDir()
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, "curl"), []byte("#!/bin/sh\nexit 13\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "provision_toolchain.sh"))
	cmd.Env = append(os.Environ(), "VERSION_CHECK_HOME="+home, "PATH="+stub+":"+os.Getenv("PATH"))
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "already exists") {
		t.Fatalf("reused extraction directory accepted: %v %s", err, output)
	}
}

// provisionWithStubCurl runs the provisioning script with a curl that logs each URL and fails, and returns the
// output, the error, the logged URLs and the home directory (not created by the test).
func provisionWithStubCurl(t *testing.T, args ...string) (string, error, []string, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "toolchain")
	stub := t.TempDir()
	log := filepath.Join(stub, "urls.log")
	script := "#!/bin/sh\nfor last; do :; done\nprintf '%s\\n' \"$last\" >> " + log + "\nexit 13\n"
	if err := os.WriteFile(filepath.Join(stub, "curl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{filepath.Join("..", "..", "scripts", "provision_toolchain.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "VERSION_CHECK_HOME="+home, "PATH="+stub+":"+os.Getenv("PATH"))
	output, err := cmd.CombinedOutput()
	var urls []string
	if data, readErr := os.ReadFile(log); readErr == nil {
		urls = strings.Fields(string(data))
	}
	return string(output), err, urls, home
}

func TestProvisioningOnlyGoCallsOnlyGoDev(t *testing.T) {
	output, err, urls, _ := provisionWithStubCurl(t, "--only", "go")
	if err == nil || len(urls) == 0 {
		t.Fatalf("expected a failing download attempt: %v %s %v", err, output, urls)
	}
	for _, url := range urls {
		if !strings.HasPrefix(url, "https://go.dev/") || strings.Contains(url, "api.github.com") {
			t.Fatalf("--only go reached %s", url)
		}
	}
}

func TestProvisioningOnlyNodeCallsOnlyNodejsOrg(t *testing.T) {
	output, err, urls, _ := provisionWithStubCurl(t, "--only", "node")
	if err == nil || len(urls) == 0 {
		t.Fatalf("expected a failing download attempt: %v %s %v", err, output, urls)
	}
	for _, url := range urls {
		if !strings.HasPrefix(url, "https://nodejs.org/") {
			t.Fatalf("--only node reached %s", url)
		}
	}
}

func TestProvisioningRejectsUnknownOnlyComponentBeforeAnyWork(t *testing.T) {
	for _, args := range [][]string{{"--only", "bogus"}, {"--only", "go,bogus"}, {"--only", ""}, {"--only"}, {"stray"}} {
		output, err, urls, home := provisionWithStubCurl(t, args...)
		if err == nil {
			t.Fatalf("%v accepted: %s", args, output)
		}
		if args[0] == "--only" && len(args) == 2 && strings.Contains(args[1], "bogus") && !strings.Contains(output, "Unknown --only component: bogus") {
			t.Fatalf("%v: wrong message %s", args, output)
		}
		if len(urls) != 0 {
			t.Fatalf("%v made downloads: %v", args, urls)
		}
		if _, statErr := os.Stat(home); statErr == nil {
			t.Fatalf("%v created the home directory", args)
		}
	}
}

func TestProvisioningWithoutArgumentsStillStartsWithTheGitHubAPI(t *testing.T) {
	_, err, urls, _ := provisionWithStubCurl(t)
	if err == nil || len(urls) == 0 || !strings.Contains(urls[0], "api.github.com") {
		t.Fatalf("default run changed: %v %v", err, urls)
	}
}

func TestObservedToolRejectsWrongVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho v1.0.0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := probeTool(path, []string{"--version"}, "2.0.0"); err == nil {
		t.Fatal("wrong executable version accepted")
	}
	if output, err := probeTool(path, []string{"--version"}, "1.0.0"); err != nil || output != "v1.0.0" {
		t.Fatalf("pinned version rejected: %q %v", output, err)
	}
}

func TestObservedToolRequiresExactVersionToken(t *testing.T) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	for _, test := range []struct {
		name, tool, expected, output string
		accept                       bool
	}{
		{"node exact", "node", "24.21.0", "v24.21.0", true},
		{"node near-match suffix", "node", "24.21.0", "v24.21.01", false},
		{"node composite prefix", "node", "24.21.0", "prefix-v24.21.0", false},
		{"node extra output", "node", "24.21.0", "v24.21.0 v25.0.0", false},
		{"node unapproved prerelease", "node", "24.21.0", "v24.21.0-rc.1", false},
		{"node unapproved metadata", "node", "24.21.0", "v24.21.0+evil", false},
		{"pnpm exact", "pnpm", "12.29.0", "12.29.0", true},
		{"pnpm longer patch", "pnpm", "12.29.0", "12.29.00", false},
		{"helm publisher build", "helm", "4.3.0", "v4.3.0+gbec5b06", true},
		{"helm unapproved build", "helm", "4.3.0", "v4.3.0+evil", false},
		{"helm unapproved prerelease", "helm", "4.3.0", "v4.3.0-rc.1+gbec5b06", false},
		{"kind real shape", "kind", "0.33.0", "kind v0.33.0 go1.26.7 " + platform, true},
		{"kind wrong version", "kind", "0.33.0", "kind v0.33.01 go1.26.7 " + platform, false},
		{"kind wrong field", "kind", "0.33.0", "kind v0.33.1 go0.33.0 " + platform, false},
		{"cosign real multiline", "cosign", "3.1.3", "cosign: A tool for Container Signing\nGitVersion:    v3.1.3\nGitCommit:     11926fa5\nGoVersion:     go1.26.4", true},
		{"cosign longer patch", "cosign", "3.1.3", "GitVersion:    v3.1.30\nGoVersion:     go1.26.4", false},
		{"cosign wrong field", "cosign", "3.1.3", "GitVersion:    v3.1.4\nGoVersion:     go3.1.3", false},
		{"cosign duplicate field", "cosign", "3.1.3", "GitVersion:    v3.1.3\nGitVersion:    v3.1.4", false},
		{"kyverno real multiline", "kyverno", "1.19.1", "Version: 1.19.1\nTime: 2026-09-10T05:20:21Z\nGit commit ID: 40ec788d", true},
		{"kyverno near-match", "kyverno", "1.19.1", "Version: 1.19.10\nTime: 2026-09-10T05:20:21Z", false},
		{"kyverno wrong field", "kyverno", "1.19.1", "Version: 1.19.2\nGitDescription: v1.19.1", false},
		{"syft wrong field", "syft", "1.52.0", "Version: 1.52.1\nGitDescription: v1.52.0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			binary := test.tool
			args := []string{"--version"}
			if test.tool == "pnpm" {
				binary = "corepack"
				args = []string{"pnpm", "--version"}
			}
			path := filepath.Join(t.TempDir(), binary)
			if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s\\n' '"+test.output+"'\n"), 0755); err != nil {
				t.Fatal(err)
			}
			actual, err := probeTool(path, args, test.expected)
			if test.accept && (err != nil || actual != test.output) {
				t.Fatalf("pinned version rejected: %q %v", actual, err)
			}
			if !test.accept && (err == nil || !strings.Contains(err.Error(), "version drift")) {
				t.Fatalf("version drift accepted or wrong error: %q %v", actual, err)
			}
		})
	}
}

func replace(t *testing.T, root, file, old, next string) {
	t.Helper()
	path := filepath.Join(root, file)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s does not contain %q", file, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, next, 1)), 0644); err != nil {
		t.Fatal(err)
	}
}

func assertRejects(t *testing.T, root, fragment string) {
	t.Helper()
	_, err := Validate(root, filepath.Join(root, toolchainpin.Path))
	if err == nil || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("want error containing %q, got %v", fragment, err)
	}
}

func TestVersionContractRejectsMissing(t *testing.T) {
	root := fixture(t)
	if err := os.Remove(filepath.Join(root, ".nvmrc")); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, ".nvmrc")
}

func TestVersionContractRejectsFloating(t *testing.T) {
	root := fixture(t)
	replace(t, root, ".tool-versions", "nodejs 24.21.0", "nodejs 24.x")
	assertRejects(t, root, "Node.js")
}

func TestVersionContractRejectsMismatch(t *testing.T) {
	root := fixture(t)
	replace(t, root, "deploy/images.lock", "18.6@", "18.5@")
	assertRejects(t, root, "PostgreSQL")
}

func TestVersionContractRejectsUnapproved(t *testing.T) {
	root := fixture(t)
	replace(t, root, ".tool-versions", "nodejs 24.21.0", "nodejs 24.21.0\nruby 3.4.1")
	assertRejects(t, root, "ruby")
}

func TestVersionContractAcceptsFixture(t *testing.T) {
	root := fixture(t)
	entries, err := Validate(root, filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"MinIO source Tag", "MinIO source Tag object", "MinIO source Peeled commit"} {
		found := false
		for _, entry := range entries {
			if entry.Component == name && entry.Status == "identity_only" && entry.Expected == entry.Actual {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing identity-only evidence for %s", name)
		}
	}
}

func TestSourceFixtureRejectsOldExternalMinIORow(t *testing.T) {
	root := fixture(t)
	old := "\"MinIO local/CI fixture\" = \"quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e\"\n"
	replace(t, root, toolchainpin.Path, "\n\n[minio_source]", "\n"+old+"\n[minio_source]")
	assertRejects(t, root, "unapproved image: MinIO local/CI fixture")
}

func TestSourceFixtureRejectsMissingOrChangedIdentity(t *testing.T) {
	for _, field := range []struct{ name, original, changed string }{
		{"Tag", "RELEASE.2025-09-07T16-13-09Z", "RELEASE.2025-10-15T17-29-55Z"},
		{"Tag object", "01ce918d8279a20e4706b96a64396146894adee4", "01ce918d8279a20e4706b96a64396146894adee5"},
		{"Peeled commit", "07c3a429bfed433e49018cb0f78a52145d4bedeb", "07c3a429bfed433e49018cb0f78a52145d4bedea"},
	} {
		for _, mutation := range []string{"missing", "changed"} {
			t.Run(field.name+"/"+mutation, func(t *testing.T) {
				root := fixture(t)
				row := "\"" + field.name + "\" = \"" + field.original + "\"\n"
				replacement := ""
				if mutation == "changed" {
					replacement = "\"" + field.name + "\" = \"" + field.changed + "\"\n"
				}
				replace(t, root, toolchainpin.Path, row, replacement)
				assertRejects(t, root, "MinIO source "+field.name)
			})
		}
	}
}

func TestVersionContractRejectsMissingOtherExternalImage(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "\"SPIRE agent\" = \"ghcr.io/spiffe/spire-agent:1.15.3@sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff\"\n", "")
	replace(t, root, "deploy/images.lock", "SPIRE agent ghcr.io/spiffe/spire-agent:1.15.3@sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff\n", "")
	assertRejects(t, root, "missing approved image: SPIRE agent")
}

// the spire-controller-manager 0.7.0 pin is an approved image and
// version; removing either row, or changing its digest, is rejected.
const (
	scmImageRow   = "\"SPIRE controller manager\" = \"ghcr.io/spiffe/spire-controller-manager:0.7.0@sha256:d7b9e710f5428ea25daa35a07083fe517ed70c23df902d21c54a0f444455a84b\"\n"
	scmLockRow    = "SPIRE controller manager ghcr.io/spiffe/spire-controller-manager:0.7.0@sha256:d7b9e710f5428ea25daa35a07083fe517ed70c23df902d21c54a0f444455a84b\n"
	scmVersionRow = "\"SPIRE controller manager\" = \"0.7.0\""
)

func TestVersionContractAcceptsSpireControllerManagerPin(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatal(err)
	}
	for file, row := range map[string]string{toolchainpin.Path: scmImageRow, "deploy/images.lock": scmLockRow} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), row) {
			t.Fatalf("%s lacks the SPIRE controller manager pin row", file)
		}
	}
}

func TestVersionContractRejectsMissingSpireControllerManager(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, scmImageRow, "")
	replace(t, root, "deploy/images.lock", scmLockRow, "")
	assertRejects(t, root, "missing approved image: SPIRE controller manager")

	root = fixture(t)
	replace(t, root, "deploy/images.lock", scmLockRow, "")
	assertRejects(t, root, "SPIRE controller manager")

	root = fixture(t)
	data, err := os.ReadFile(filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, scmVersionRow) {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(filepath.Join(root, toolchainpin.Path), []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "missing approved contract entry: SPIRE controller manager")
}

func TestVersionContractRejectsChangedSpireControllerManagerDigest(t *testing.T) {
	root := fixture(t)
	replace(t, root, "deploy/images.lock", scmLockRow, strings.Replace(scmLockRow, "d7b9e710", "d7b9e711", 1))
	assertRejects(t, root, "SPIRE controller manager")
}

// the distroless static-debian13:nonroot runtime base of the
// tool-gw, worker-temporal and sandbox-controller images is an approved image pinned by its OCI
// index digest (verified against gcr.io on 2026-10-03). Removing the row from either file, changing
// the digest or dropping it to the moving tag is rejected.
const (
	distrolessImageRow = "\"Distroless static runtime\" = \"gcr.io/distroless/static-debian13:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3\"\n"
	distrolessLockRow  = "Distroless static runtime gcr.io/distroless/static-debian13:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3\n"
)

func TestVersionContractAcceptsDistrolessStaticPin(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatal(err)
	}
	for file, row := range map[string]string{toolchainpin.Path: distrolessImageRow, "deploy/images.lock": distrolessLockRow} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(data), row) != 1 {
			t.Fatalf("%s lacks exactly one distroless static runtime pin row", file)
		}
	}
}

func TestVersionContractRejectsMissingDistrolessStatic(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, distrolessImageRow, "")
	replace(t, root, "deploy/images.lock", distrolessLockRow, "")
	assertRejects(t, root, "missing approved image: Distroless static runtime")

	root = fixture(t)
	replace(t, root, "deploy/images.lock", distrolessLockRow, "")
	assertRejects(t, root, "Distroless static runtime")

	root = fixture(t)
	replace(t, root, toolchainpin.Path, distrolessImageRow, "")
	assertRejects(t, root, "Distroless static runtime")
}

func TestVersionContractRejectsChangedDistrolessStaticDigest(t *testing.T) {
	root := fixture(t)
	replace(t, root, "deploy/images.lock", distrolessLockRow, strings.Replace(distrolessLockRow, "e2e927ec", "e2e927ed", 1))
	assertRejects(t, root, "Distroless static runtime")

	root = fixture(t)
	replace(t, root, toolchainpin.Path, distrolessImageRow, strings.Replace(distrolessImageRow, "@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3", "", 1))
	assertRejects(t, root, "Distroless static runtime: missing immutable image digest")
}

func TestVersionContractRejectsMissingNodeImage(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "\"Node.js\" = \"docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4\"\n", "")
	replace(t, root, "deploy/images.lock", "Node.js docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4\n", "")
	assertRejects(t, root, "missing approved image: Node.js")
}

func TestVersionContractRejectsMissingGoBuilderImage(t *testing.T) {
	row := "\"Go builder\" = \"docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb\"\n"
	lock := "Go builder docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb\n"
	for _, pair := range [][2]string{{toolchainpin.Path, row}, {"deploy/images.lock", lock}} {
		root := fixture(t)
		path := filepath.Join(root, pair[0])
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !strings.Contains(string(data), pair[1]) {
			t.Fatalf("missing fixture row in %s", pair[0])
		}
		if writeErr := os.WriteFile(path, []byte(strings.Replace(string(data), pair[1], "", 1)), 0644); writeErr != nil {
			t.Fatal(writeErr)
		}
		assertRejects(t, root, "Go builder")
	}
}

func TestGoBuilderOCIIndexRejectsForeignSourceAndMissingArch(t *testing.T) {
	good := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:6fe2543c0b54c17b8b2f76b53fa15c6b4136bcf5bbb2f3f142546d688ca39ae8","platform":{"os":"linux","architecture":"amd64"},"annotations":{"org.opencontainers.image.source":"https://github.com/docker-library/golang.git#6a281cfd65917e30ce60ab1398cf98e1e661c124:1.27/trixie","org.opencontainers.image.revision":"6a281cfd65917e30ce60ab1398cf98e1e661c124","org.opencontainers.image.version":"1.27.5-trixie"}},{"digest":"sha256:415670ab4a30986227548917c70397d4197aaed50dd7d0e79a2bb29803b1ac1d","platform":{"os":"linux","architecture":"arm64","variant":"v8"},"annotations":{"org.opencontainers.image.source":"https://github.com/docker-library/golang.git#6a281cfd65917e30ce60ab1398cf98e1e661c124:1.27/trixie","org.opencontainers.image.revision":"6a281cfd65917e30ce60ab1398cf98e1e661c124","org.opencontainers.image.version":"1.27.5-trixie"}}]}`)
	if err := verifyGoBuilderIndex(good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, before, after string }{
		{"publisher", "https://github.com/docker-library/golang.git", "https://example.invalid/golang.git"},
		{"amd64 digest", "sha256:6fe2543c0b54c17b8b2f76b53fa15c6b4136bcf5bbb2f3f142546d688ca39ae8", "sha256:" + strings.Repeat("0", 64)},
		{"arm64 digest", "sha256:415670ab4a30986227548917c70397d4197aaed50dd7d0e79a2bb29803b1ac1d", "sha256:" + strings.Repeat("0", 64)},
		{"arm64 variant", `"variant":"v8"`, `"variant":"v7"`},
		{"version", "1.27.5-trixie", "1.27.0-trixie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyGoBuilderIndex([]byte(strings.ReplaceAll(string(good), tc.before, tc.after))); err == nil {
				t.Fatal("tampered Go builder manifest accepted")
			}
		})
	}
	if err := verifyGoBuilderIndex([]byte(`{"schemaVersion":2,"manifests":[]}`)); err == nil {
		t.Fatal("missing Go platform accepted")
	}
}

func TestVerifyNodeImageIndexRejectsWrongPlatformDigestAndPublisher(t *testing.T) {
	good := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:5a750d3be5e5c80275f8c9a5367c3aed99c2875656590c8d0701c7ee687f5f0a","platform":{"os":"linux","architecture":"amd64"},"annotations":{"org.opencontainers.image.source":"https://github.com/nodejs/docker-node.git#93a7bafc324a85ac1ee461604cff87cffacb6d7a:24/bookworm","org.opencontainers.image.revision":"93a7bafc324a85ac1ee461604cff87cffacb6d7a","org.opencontainers.image.version":"24"}},{"digest":"sha256:91882e0e5959240d4413fc42c180022bbdd09c5491e00e75faa6c100d8d7751b","platform":{"os":"linux","architecture":"arm64","variant":"v8"},"annotations":{"org.opencontainers.image.source":"https://github.com/nodejs/docker-node.git#93a7bafc324a85ac1ee461604cff87cffacb6d7a:24/bookworm","org.opencontainers.image.revision":"93a7bafc324a85ac1ee461604cff87cffacb6d7a","org.opencontainers.image.version":"24"}}]}`)
	if err := verifyNodeImageIndex(good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"amd64 digest", "sha256:5a750d3be5e5c80275f8c9a5367c3aed99c2875656590c8d0701c7ee687f5f0a", "sha256:" + strings.Repeat("0", 64)},
		{"arm64 digest", "sha256:91882e0e5959240d4413fc42c180022bbdd09c5491e00e75faa6c100d8d7751b", "sha256:" + strings.Repeat("0", 64)},
		{"publisher", "https://github.com/nodejs/docker-node.git", "https://example.invalid/docker-node.git"},
		{"revision", "93a7bafc324a85ac1ee461604cff87cffacb6d7a", strings.Repeat("0", 40)},
		{"variant", `"variant":"v8"`, `"variant":"v7"`},
		{"tag annotation", `"org.opencontainers.image.version":"24"`, `"org.opencontainers.image.version":"latest"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyNodeImageIndex([]byte(strings.ReplaceAll(string(good), tc.old, tc.replacement))); err == nil {
				t.Fatal("incorrect Node image metadata accepted")
			}
		})
	}
	if err := verifyNodeImageIndex([]byte(`{"schemaVersion":2,"manifests":[]}`)); err == nil {
		t.Fatal("missing image index manifests accepted")
	}
}

func TestVersionContractRejectsChecksumDrift(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "ci/checksums.lock")
	if err := os.WriteFile(path, []byte("Go 1.27.5 darwin-arm64 "+strings.Repeat("0", 64)+" https://go.dev/dl/?mode=json\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "checksum")
}

func TestVersionContractRejectsLockfileDrift(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "pnpm-lock.yaml")
	if err := os.WriteFile(path, []byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.3.0\n        version: 12.3.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "pnpm-lock.yaml")
}

func TestVersionContractRejectsGoModuleDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "github.com/testcontainers/testcontainers-go v0.44.0", "github.com/removed/module v0.44.0")
	assertRejects(t, root, "testcontainers")
}

func TestVersionContractRejectsThirdLockDocument(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "pnpm-lock.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("---\nlockfileVersion: '9.0'\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "multiple YAML documents")
}

func TestLockImporterAcceptsGeneratedTwoDocumentFormat(t *testing.T) {
	root := fixture(t)
	data, err := os.ReadFile(filepath.Join(root, "pnpm-lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	locked, err := lockImporter(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if locked["packageManagerDependencies/pnpm"] != [2]string{"12.29.0", "12.29.0"} || locked["dependencies/react"] != [2]string{"19.3.0", "19.3.0"} {
		t.Fatalf("wrong effective pins: %v", locked)
	}
}

func TestLockImporterRejectsSingleHandMergedDocument(t *testing.T) {
	lock := "lockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.29.0\n        version: 12.29.0\n    dependencies:\n      react:\n        specifier: 19.3.0\n        version: 19.3.0\npackages:\n"
	if _, err := lockImporter(lock); err == nil {
		t.Fatal("single hand-merged document is not a usable pnpm 12 lock")
	}
}

func TestLockImporterRejectsDecoyFirstDocumentPin(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", "configDependencies: {}", "dependencies:\n      react:\n        specifier: 19.3.0\n        version: 19.3.0")
	data, err := os.ReadFile(filepath.Join(root, "pnpm-lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockImporter(string(data)); err == nil {
		t.Fatal("application pins in manager document must be rejected")
	}
}

func TestLockImporterReadsSecondDocumentPin(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", "specifier: 19.3.0", "specifier: 19.2.0")
	data, err := os.ReadFile(filepath.Join(root, "pnpm-lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	locked, err := lockImporter(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if locked["dependencies/react"][0] != "19.2.0" {
		t.Fatalf("second document specifier not effective: %v", locked)
	}
}

func TestVersionContractRejectsWrongResolvedManager(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", "version: 12.29.0", "version: 12.3.0")
	assertRejects(t, root, "pnpm resolved")
}

// pnpmPackageManager is the root packageManager: the approved pnpm with its publisher digest.
const pnpmPackageManager = "pnpm@12.29.0+sha512.deae9ae2928a517c74b622f46829a861265c024d8a26f0900d551a894f026951b8c3a8bfa09cccda152d354adae29fdea33667f67ad6b19c079450a5239a2871"

func TestVersionContractRejectsModifiedPnpmIntegrity(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", approvedPnpmIntegrity, "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
	assertRejects(t, root, "pnpm@12.29.0 integrity")
}

func TestVersionContractRejectsPackageManagerWithoutDigest(t *testing.T) {
	root := fixture(t)
	replace(t, root, "package.json", `"`+pnpmPackageManager+`"`, `"pnpm@12.29.0"`)
	assertRejects(t, root, `pnpm in package.json: expected "`+pnpmPackageManager+`", got "pnpm@12.29.0"`)
}

// The versions GHSA-jg5c-8mvg-5wph affects must not satisfy the contract, even when every file agrees.
func TestVersionContractRejectsVulnerablePnpm(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, `"pnpm" = "12.29.0"`, `"pnpm" = "12.9.0"`)
	replace(t, root, ".tool-versions", "pnpm 12.29.0", "pnpm 12.9.0")
	replace(t, root, "package.json", pnpmPackageManager, "pnpm@12.9.0+sha512.deae9ae2928a517c74b622f46829a861265c024d8a26f0900d551a894f026951b8c3a8bfa09cccda152d354adae29fdea33667f67ad6b19c079450a5239a2871")
	replace(t, root, "pnpm-lock.yaml", "specifier: 12.29.0\n        version: 12.29.0", "specifier: 12.9.0\n        version: 12.9.0")
	assertRejects(t, root, "pnpm: expected the approved version 12.29.0, got 12.9.0")
}

// the next tarball is pinned by integrity.
func TestVersionContractRejectsModifiedNextIntegrity(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", "sha512-B70cRnJcU6bYtTNOp3dA2kQypTQ1hLvqUvKqK/nsuRDXOj6dMpsC3KLk2AFCE3ZAM22/9ZRRbnOkuonQN4k1tA==", "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
	assertRejects(t, root, "next@16.5.3 integrity")
}

// 16.5.1 is the last release that the advisories of 2026-12-15 affect; 16.3.5 has GHSA-vcvr-r3jv-pc5j.
func TestVersionContractRejectsVulnerableNext(t *testing.T) {
	for _, version := range []string{"16.5.1", "16.3.5"} {
		root := fixture(t)
		replace(t, root, "package.json", `"next": "16.5.3"`, `"next": "`+version+`"`)
		assertRejects(t, root, `next in package.json: expected "16.5.3", got "`+version+`"`)
	}
}

func TestIntegrationPnpmRejectsModifiedNextTarball(t *testing.T) {
	home := os.Getenv("VERSION_CHECK_HOME")
	if home == "" {
		t.Skip("requires isolated publisher-verified Node/Corepack")
	}
	if err := requireToolPath("node", filepath.Join(home, "node", "bin", "node")); err != nil {
		t.Fatal(err)
	}
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", approvedNextIntegrity, "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
	cmd := exec.Command(filepath.Join(home, "node", "bin", "corepack"), "pnpm", "install", "--frozen-lockfile", "--ignore-scripts", "--store-dir", filepath.Join(t.TempDir(), "store"))
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("tampered next tarball integrity installed: %s", output)
	}
	if !strings.Contains(strings.ToLower(string(output)), "integrity") && !strings.Contains(strings.ToLower(string(output)), "checksum") {
		t.Fatalf("unexpected pnpm error (not integrity): %v %s", err, output)
	}
	// The refusal must be the tampered next tarball, not the package manager's own packages.
	if !strings.Contains(string(output), "next") && !strings.Contains(string(output), "sha512-AAAA") {
		t.Fatalf("pnpm refused something other than the tampered next tarball: %s", output)
	}
	if strings.Contains(string(output), "@pnpm/exe") || strings.Contains(string(output), "pnpm@"+approvedPnpmVersion) {
		t.Fatalf("pnpm refused its own packages, not the tampered next tarball: %s", output)
	}
}

// skipWithoutCIWorkflow skips a test that reads the repository's CI workflow when the tree has none, as a public
// export has none; the repository that has the workflow always runs the test.
func skipWithoutCIWorkflow(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join("..", "..", ".github", "workflows", "ci.yml")); errors.Is(err, fs.ErrNotExist) {
		t.Skip(".github/workflows/ci.yml is not in this tree")
	}
}

// TestSkipWithoutCIWorkflowFollowsTheTree: the skip fires exactly when the tree has no ci.yml.
func TestSkipWithoutCIWorkflowFollowsTheTree(t *testing.T) {
	_, err := os.Stat(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	skipped := false
	t.Run("probe", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		skipWithoutCIWorkflow(t)
	})
	if skipped != errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ci.yml stat error %v, the skip fired=%v", err, skipped)
	}
}

func TestCICompatibilityFixtureIndependentOfImageReport(t *testing.T) {
	skipWithoutCIWorkflow(t)
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	fixture := strings.Index(workflow, "- name: Validate Kubernetes API fixture")
	report := strings.Index(workflow, "- name: Resolve locked image manifests")
	if fixture < 0 || report <= fixture {
		t.Fatal("fixture must be an independent step preceding the fail-closed image report")
	}
	if !strings.Contains(workflow[fixture:report], "./scripts/test_k8s_compat.sh --versions 1.35,1.36,1.37") {
		t.Fatal("Kubernetes fixture not run in independent step")
	}
	if strings.Contains(workflow[fixture:report], "go run ./ci/version-check") {
		t.Fatal("registry report blocks fixture step")
	}
}

func TestSuccessfulImageResolutionReportStillRequiresFixtureChartAndQA(t *testing.T) {
	if _, err := gateStatusAfterImages(12, 13); err == nil {
		t.Fatal("incomplete image set accepted")
	}
	status, err := gateStatusAfterImages(13, 13)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "source_fixture") || !strings.Contains(status, "chart") || !strings.Contains(status, "qa") {
		t.Fatalf("incorrect post-resolution status: %s", status)
	}
}

func TestVersionContractRejectsDecoyImporter(t *testing.T) {
	root := fixture(t)
	replace(t, root, "pnpm-lock.yaml", "specifier: 12.29.0", "specifier: 12.x")
	path := filepath.Join(root, "pnpm-lock.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("decoy:\n  pnpm:\n    specifier: 12.29.0\n    version: 12.29.0\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "pnpm-lock.yaml")
}

func TestVersionContractRejectsFloatingPackageDependency(t *testing.T) {
	root := fixture(t)
	replace(t, root, "package.json", `"`+pnpmPackageManager+`"`, `"`+pnpmPackageManager+`","dependencies":{"extra":"^1.0.0"}`)
	assertRejects(t, root, "extra")
}

func TestVersionContractRejectsFloatingGoDependency(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "go 1.27.5", "go 1.27.5\nrequire example.com/extra v1.0.0-0")
	assertRejects(t, root, "extra")
}

func TestVersionContractRejectsMissingProtobufRuntimeRow(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "\"Protobuf Go runtime\" = \"1.36.11\"", "\"Removed protobuf pin\" = \"1.36.11\"")
	assertRejects(t, root, "Protobuf Go runtime")
}

func TestVersionContractRejectsProtobufRuntimeDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "=> google.golang.org/protobuf v1.36.11", "=> google.golang.org/protobuf v1.36.10")
	assertRejects(t, root, "google.golang.org/protobuf")
}

func TestVersionContractRejectsMissingDirectTestkitModules(t *testing.T) {
	for _, dependency := range []string{
		"github.com/testcontainers/testcontainers-go/modules/compose v0.44.0",
		"github.com/lib/pq v1.10.9",
	} {
		t.Run(dependency, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", dependency+"\n", "")
			assertRejects(t, root, dependency[:strings.IndexByte(dependency, ' ')])
		})
	}
}

func TestVersionContractRejectsCommentedProtobufOverride(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "replace google.golang.org/protobuf v1.36.12-0.20260120151049-f2248ac996af => google.golang.org/protobuf v1.36.11", "// replace google.golang.org/protobuf v1.36.12-0.20260120151049-f2248ac996af => google.golang.org/protobuf v1.36.11")
	assertRejects(t, root, "google.golang.org/protobuf")
}

func TestVersionContractRejectsDirectProtobufDowngradeWithCommentedOverride(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "\tgoogle.golang.org/protobuf v1.36.12\n", "\tgoogle.golang.org/protobuf v1.36.11\n")
	replace(t, root, "go.mod", "replace google.golang.org/protobuf v1.36.12 => google.golang.org/protobuf v1.36.11", "// replace google.golang.org/protobuf v1.36.12 => google.golang.org/protobuf v1.36.11")
	assertRejects(t, root, "google.golang.org/protobuf")
}

func TestVersionContractRejectsExactIndirectGraphDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "dario.cat/mergo v1.0.2 // indirect", "dario.cat/mergo v1.0.3 // indirect")
	assertRejects(t, root, "indirect graph")
}

// the approved HTTP/2 repair includes the minimum companion module closure.
// Build the proposed graph independently of the checkout's current requirements so
// an old reviewed fingerprint cannot accidentally accept the newly approved graph.
func TestVersionContractAcceptsReviewedXNetSecurityClosure(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "go.mod")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	value := string(data)
	for _, tc := range []struct{ module, previous, approved string }{
		// User-approved 2026-12-11: the closure moved to x/net v0.64.0 (previous = the closure before it).
		{"golang.org/x/net", "v0.63.0", "v0.64.0"},
		{"golang.org/x/crypto", "v0.59.0", "v0.60.0"},
		{"golang.org/x/sys", "v0.50.0", "v0.50.0"},
		{"golang.org/x/term", "v0.48.0", "v0.48.0"},
		{"golang.org/x/text", "v0.44.0", "v0.44.0"},
		{"golang.org/x/sync", "v0.25.0", "v0.25.0"},
	} {
		value = strings.ReplaceAll(value, tc.module+" "+tc.previous+" // indirect", tc.module+" "+tc.approved+" // indirect")
	}
	if err := os.WriteFile(path, []byte(value), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("reviewed x/net security closure rejected: %v", err)
	}
}

func TestVersionContractRejectsReviewedXNetClosureRollback(t *testing.T) {
	for _, tc := range []struct{ module, approved, previous string }{
		// User-approved 2026-12-11: the approved closure is x/net v0.64.0 etc.; both earlier closures are rollbacks.
		{"golang.org/x/net", "v0.64.0", "v0.63.0"},
		{"golang.org/x/net", "v0.64.0", "v0.60.0"},
		{"golang.org/x/crypto", "v0.60.0", "v0.57.0"},
		{"golang.org/x/sys", "v0.50.0", "v0.48.0"},
		{"golang.org/x/term", "v0.48.0", "v0.46.0"},
		{"golang.org/x/text", "v0.44.0", "v0.42.0"},
		{"golang.org/x/sync", "v0.25.0", "v0.23.0"},
	} {
		t.Run(tc.module, func(t *testing.T) {
			root := fixture(t)
			if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
				t.Fatalf("approved graph rejected before rollback: %v", err)
			}
			replace(t, root, "go.mod", "\t"+tc.module+" "+tc.approved+" // indirect\n", "\t"+tc.module+" "+tc.previous+" // indirect\n")
			assertRejects(t, root, "indirect graph")
		})
	}
}

// rolling any govulncheck-fixed indirect module back to its vulnerable release
// is indirect-graph drift.
func TestVersionContractRejectsVulnerableIndirectRollback(t *testing.T) {
	// containerd/v2 v2.2.9 fixes GO-2026-6597, so v2.2.8 is a rollback too.
	// containerd/v2 is now v2.2.10 (GO-2026-7007) and x/crypto v0.59.0; v2.2.9 and v0.57.0 are rollbacks.
	for _, tc := range []struct{ module, current, vulnerable string }{
		{"github.com/containerd/containerd/v2", "v2.2.10", "v2.2.9"},
		{"github.com/containerd/containerd/v2", "v2.2.10", "v2.2.8"},
		{"github.com/containerd/containerd/v2", "v2.2.10", "v2.2.5"},
		{"golang.org/x/crypto", "v0.60.0", "v0.57.0"},
		{"golang.org/x/crypto", "v0.60.0", "v0.55.0"},
		{"golang.org/x/net", "v0.64.0", "v0.63.0"},
		{"github.com/moby/buildkit", "v0.31.1", "v0.31.0"},
		{"github.com/moby/go-archive", "v0.3.0", "v0.2.0"},
		{"github.com/moby/sys/user", "v0.4.1", "v0.4.0"},
	} {
		t.Run(tc.module+"@"+tc.vulnerable, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", "\t"+tc.module+" "+tc.current+" // indirect\n", "\t"+tc.module+" "+tc.vulnerable+" // indirect\n")
			assertRejects(t, root, "indirect graph")
		})
	}
}

func TestVersionContractAcceptsPinnedTelemetryGraph(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved telemetry graph rejected: %v", err)
	}
}

func TestVersionContractRejectsTelemetryModuleDrift(t *testing.T) {
	for _, module := range []string{
		"github.com/prometheus/client_golang",
		"go.opentelemetry.io/otel",
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp",
		"go.opentelemetry.io/otel/sdk",
		"go.opentelemetry.io/otel/trace",
	} {
		t.Run(module, func(t *testing.T) {
			root := fixture(t)
			version := "v1.47.0" //
			if module == "github.com/prometheus/client_golang" {
				version = "v1.24.1"
			}
			replace(t, root, "go.mod", "\t"+module+" "+version+"\n", "\t"+module+" v0.0.0\n")
			assertRejects(t, root, module)
		})
	}
}

func TestVersionContractAcceptsPinnedTemporalSDKGraph(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved Temporal SDK graph rejected: %v", err)
	}
}

func TestVersionContractRejectsTemporalSDKDrift(t *testing.T) {
	for module, version := range map[string]string{"go.temporal.io/sdk": "v1.49.0", "go.temporal.io/api": "v1.63.5"} {
		t.Run(module+"/version", func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", "\t"+module+" "+version+"\n", "\t"+module+" v0.0.0\n")
			assertRejects(t, root, module)
		})
		t.Run(module+"/missing", func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", "\t"+module+" "+version+"\n", "")
			assertRejects(t, root, module)
		})
		t.Run(module+"/indirect", func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", "\t"+module+" "+version+"\n", "\t"+module+" "+version+" // indirect\n")
			assertRejects(t, root, module)
		})
	}
	// A Temporal transitive module changing version is indirect-graph drift.
	root := fixture(t)
	replace(t, root, "go.mod", "\tgithub.com/nexus-rpc/sdk-go v0.7.0 // indirect\n", "\tgithub.com/nexus-rpc/sdk-go v0.7.1 // indirect\n")
	assertRejects(t, root, "indirect graph")
}

// go-spiffe v2.8.2 is an approved direct dependency; it adds only
// github.com/go-jose/go-jose/v4 v4.1.5 (v4.1.9 since) to the reviewed indirect graph.
func TestVersionContractAcceptsPinnedSPIFFEGraph(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved go-spiffe graph rejected: %v", err)
	}
}

func TestVersionContractRejectsSPIFFEModuleDrift(t *testing.T) {
	cases := map[string][2]string{
		"version drift":               {"\tgithub.com/spiffe/go-spiffe/v2 v2.8.2\n", "\tgithub.com/spiffe/go-spiffe/v2 v2.8.1\n"},
		"marked indirect":             {"\tgithub.com/spiffe/go-spiffe/v2 v2.8.2\n", "\tgithub.com/spiffe/go-spiffe/v2 v2.8.2 // indirect\n"},
		"missing":                     {"\tgithub.com/spiffe/go-spiffe/v2 v2.8.2\n", ""},
		"go-jose drift":               {"\tgithub.com/go-jose/go-jose/v4 v4.1.9 // indirect\n", "\tgithub.com/go-jose/go-jose/v4 v4.1.8 // indirect\n"},
		"go-jose vulnerable rollback": {"\tgithub.com/go-jose/go-jose/v4 v4.1.9 // indirect\n", "\tgithub.com/go-jose/go-jose/v4 v4.1.5 // indirect\n"}, // CVE-2026-116587
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", edit[0], edit[1])
			want := "github.com/spiffe/go-spiffe/v2"
			if strings.HasPrefix(name, "go-jose") {
				want = "indirect graph"
			}
			assertRejects(t, root, want)
		})
	}
}

// franz-go v1.21.6 is an approved direct dependency for the
// optional exec.events.kafka pack. It adds only github.com/pierrec/lz4/v4 v4.1.26 and
// github.com/twmb/franz-go/pkg/kmsg v1.13.1 to the reviewed indirect graph and moves no
// existing pin: v1.22.x would upgrade the approved github.com/klauspost/compress v1.19.1.
func TestVersionContractApprovesFranzGo(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved franz-go graph rejected: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"\tgithub.com/twmb/franz-go v1.21.6\n",
		"\tgithub.com/pierrec/lz4/v4 v4.1.26 // indirect\n",
		"\tgithub.com/twmb/franz-go/pkg/kmsg v1.13.1 // indirect\n",
		"\tgithub.com/klauspost/compress v1.20.5\n", //
	} {
		if strings.Count(string(data), line) != 1 {
			t.Fatalf("go.mod must carry exactly one %q", line)
		}
	}
}

func TestVersionContractRejectsUnapprovedFranzGo(t *testing.T) {
	cases := map[string][3]string{
		"latest tag":                   {"\tgithub.com/twmb/franz-go v1.21.6\n", "\tgithub.com/twmb/franz-go v1.22.1\n", "github.com/twmb/franz-go"},
		"marked indirect":              {"\tgithub.com/twmb/franz-go v1.21.6\n", "\tgithub.com/twmb/franz-go v1.21.6 // indirect\n", "github.com/twmb/franz-go"},
		"missing":                      {"\tgithub.com/twmb/franz-go v1.21.6\n", "", "github.com/twmb/franz-go"},
		"lz4 drift":                    {"\tgithub.com/pierrec/lz4/v4 v4.1.26 // indirect\n", "\tgithub.com/pierrec/lz4/v4 v4.1.30 // indirect\n", "indirect graph"},
		"kmsg drift":                   {"\tgithub.com/twmb/franz-go/pkg/kmsg v1.13.1 // indirect\n", "\tgithub.com/twmb/franz-go/pkg/kmsg v1.14.0 // indirect\n", "indirect graph"},
		"kmsg made direct":             {"\tgithub.com/twmb/franz-go/pkg/kmsg v1.13.1 // indirect\n", "\tgithub.com/twmb/franz-go/pkg/kmsg v1.13.1\n", "github.com/twmb/franz-go/pkg/kmsg"},
		"compress pin moved":           {"\tgithub.com/klauspost/compress v1.20.5\n", "\tgithub.com/klauspost/compress v1.20.4\n", "github.com/klauspost/compress"},
		"compress vulnerable rollback": {"\tgithub.com/klauspost/compress v1.20.5\n", "\tgithub.com/klauspost/compress v1.19.1\n", "github.com/klauspost/compress"}, // GO-2026-6865
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", edit[0], edit[1])
			assertRejects(t, root, edit[2])
		})
	}
}

// client-go, api and apimachinery v0.37.0 are approved direct
// dependencies; their reviewed transitive delta (cbor v2.9.1, structured-merge-diff v6.4.2,
// kube-openapi, k8s.io/utils, gnostic-models, json-patch.v4, ...) is pinned by the indirect
// graph fingerprint.
func TestVersionContractAcceptsPinnedClientGoGraph(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved client-go graph rejected: %v", err)
	}
}

func TestVersionContractRejectsClientGoDrift(t *testing.T) {
	for _, module := range []string{"k8s.io/client-go", "k8s.io/api", "k8s.io/apimachinery"} {
		for name, edit := range map[string][2]string{
			"version drift":   {"\t" + module + " v0.37.0\n", "\t" + module + " v0.36.0\n"},
			"marked indirect": {"\t" + module + " v0.37.0\n", "\t" + module + " v0.37.0 // indirect\n"},
			"missing":         {"\t" + module + " v0.37.0\n", ""},
		} {
			t.Run(module+"/"+name, func(t *testing.T) {
				root := fixture(t)
				replace(t, root, "go.mod", edit[0], edit[1])
				assertRejects(t, root, module)
			})
		}
	}
	for name, edit := range map[string][2]string{
		"cbor drift":                  {"\tgithub.com/fxamacker/cbor/v2 v2.9.1 // indirect\n", "\tgithub.com/fxamacker/cbor/v2 v2.9.0 // indirect\n"},
		"structured-merge-diff drift": {"\tsigs.k8s.io/structured-merge-diff/v6 v6.4.2 // indirect\n", "\tsigs.k8s.io/structured-merge-diff/v6 v6.3.0 // indirect\n"},
		"json-patch removed":          {"\tgopkg.in/evanphx/json-patch.v4 v4.13.0 // indirect\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", edit[0], edit[1])
			assertRejects(t, root, "indirect graph")
		})
	}
}

func TestVersionContractRejectsMissingOPAPin(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "\tgithub.com/open-policy-agent/opa v1.20.2\n", "")
	assertRejects(t, root, "github.com/open-policy-agent/opa")
}

func TestVersionContractRejectsDriftedOPAPin(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "github.com/open-policy-agent/opa v1.20.2", "github.com/open-policy-agent/opa v1.20.1")
	assertRejects(t, root, "github.com/open-policy-agent/opa")
}

func TestVersionContractRejectsMissingYAMLDecoderRow(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "\"YAML Go decoder\" = \"3.0.1\"", "\"Removed YAML pin\" = \"3.0.1\"")
	assertRejects(t, root, "YAML Go decoder")
}

func TestVersionContractRejectsYAMLDecoderDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "gopkg.in/yaml.v3 v3.0.1", "gopkg.in/yaml.v3 v3.0.0")
	assertRejects(t, root, "gopkg.in/yaml.v3")
}

func TestContractRejectsMissingApprovedComponent(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "contract.toml")
	modified := strings.Replace(string(data), "\"Buf CLI\" = \"1.73.0\"", "\"Omitted CLI\" = \"1.73.0\"", 1)
	if err := os.WriteFile(path, []byte(modified), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := contract(path); err == nil || !strings.Contains(err.Error(), "Buf CLI") {
		t.Fatalf("missing approved CLI accepted: %v", err)
	}
}

func TestSourceFixtureRejectsMissingIdentityAfterTitleChange(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "# Toolchain and platform pins: exact versions, image digests, source identities and checksums.", "# Updated pins")
	replace(t, root, toolchainpin.Path, "\"Tag object\" = \"01ce918d8279a20e4706b96a64396146894adee4\"\n", "")
	assertRejects(t, root, "MinIO source Tag object")
}

func TestChecksumLockRejectsMissingPlatformAndDuplicate(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "ci/checksums.lock")
	if err := os.WriteFile(path, []byte("Go 1.27.5 darwin-arm64 fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 https://go.dev/dl/?mode=json\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "linux-amd64")
	if err := os.WriteFile(path, []byte(strings.Repeat("Go 1.27.5 darwin-arm64 fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 https://go.dev/dl/?mode=json\n", 2)), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "duplicate")
}

func TestLinuxArm64LockRequiresPublisherVerifiedHashes(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []struct{ name, original, changed, errorText string }{
		{"missing", "Go 1.27.5 linux-arm64 6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb https://go.dev/dl/?mode=json\n", "", "missing Go/linux-arm64"},
		{"drift", "c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a", strings.Repeat("0", 64), "unverified checksum for Cosign/linux-arm64"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "ci/checksums.lock", mutation.original, mutation.changed)
			assertRejects(t, root, mutation.errorText)
		})
	}
}

func TestDownloadedEntriesSelectLinuxArm64AndRejectUnknownTuple(t *testing.T) {
	assets := map[string]string{
		"Go": "go1.27.5.linux-arm64.tar.gz", "Node.js": "node-v24.21.0-linux-arm64.tar.xz",
		"kind": "kind-linux-arm64", "kubeconform": "kubeconform-linux-arm64.tar.gz",
		"Buf CLI": "buf-Linux-aarch64.tar.gz", "Cosign": "cosign-linux-arm64",
		"Docker Compose": "docker-compose-linux-aarch64", "Hadolint": "hadolint-linux-arm64",
		"Helm": "helm-v4.3.0-linux-arm64.tar.gz", "Kyverno controller and CLI": "kyverno-cli_v1.19.1_linux_arm64.tar.gz",
		"OpenTofu": "tofu_1.12.6_linux_arm64.tar.gz", "Syft": "syft_1.52.0_linux_arm64.tar.gz",
		"Trivy": "trivy_0.74.0_Linux-ARM64.tar.gz", "golang-migrate": "migrate.linux-arm64.tar.gz",
		"gosec": "gosec_2.29.0_linux_arm64.tar.gz", "gitleaks": "gitleaks_8.30.1_linux_arm64.tar.gz",
	}
	dir := t.TempDir()
	const helloSHA = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	entries := make([]Entry, 0, len(assets))
	for name, asset := range assets {
		if err := os.WriteFile(filepath.Join(dir, asset), []byte("hello"), 0644); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, Entry{Component: name + "/linux-arm64", Expected: helloSHA, Status: "unverified_binary"})
	}
	if err := verifyDownloadedEntries(entries, dir, "linux-arm64"); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Status != "pass" || entry.Actual != helloSHA {
			t.Fatalf("arm64 archive was not verified: %+v", entry)
		}
	}
	if err := verifyDownloadedEntries(nil, dir, "linux-ppc64le"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unsupported tuple accepted: %v", err)
	}
}

func TestReportEnvironmentUsesActualRuntime(t *testing.T) {
	root := evidenceRepository(t, "")
	versions, images, identity, err := contract(filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	resolver := func(ref string) (string, error) { return ref[len(ref)-64:], nil }
	platform := runtime.GOOS + "/" + runtime.GOARCH
	forged := map[string]string{"platform": "linux/arm64"}
	if platform == "linux/arm64" {
		forged["platform"] = "darwin/arm64"
	}
	if _, err := composeReport(root, nil, versions, images, identity, forged, resolver); err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("misrepresented environment accepted: %v", err)
	}
	report, err := composeReport(root, nil, versions, images, identity, map[string]string{}, resolver)
	if err != nil || report.Environment != platform || report.ObservedTools["platform"] != platform {
		t.Fatalf("report environment does not reflect runtime: %s / %v / %v", report.Environment, report.ObservedTools, err)
	}
}

func TestImageManifestRejectsDifferentBytes(t *testing.T) {
	ref := "docker.io/library/postgres:18.6@sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	if _, err := verifyImageManifest(ref, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyImageManifest(ref, []byte(`{"tag":"mutable"}`)); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("different manifest bytes accepted: %v", err)
	}
}

func TestChecksumLockRejectsUntrustedPublisher(t *testing.T) {
	root := fixture(t)
	replace(t, root, "ci/checksums.lock", "https://go.dev/dl/?mode=json", "https://example.org/fake-checksum")
	assertRejects(t, root, "publisher")
}

func TestResolveImageFailsClosedOnRegistryError(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "docker")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 17\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root+":"+os.Getenv("PATH"))
	if _, err := resolveImage("docker.io/library/postgres:18.6@sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"); err == nil {
		t.Fatal("registry failure treated as successful digest resolution")
	}
}

func TestVersionContractRejectsAdditionalChecksumDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "ci/checksums.lock", "7eb1b167b729815b470e88d85cc1dbcb5d16bfbe73af248c9ed20cfbc4de060b", strings.Repeat("a", 64))
	assertRejects(t, root, "unverified checksum for Buf CLI/darwin-arm64")
}

func TestVerifyArtifactRejectsMutatedDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buf-Darwin-arm64.tar.gz")
	if err := os.WriteFile(path, []byte("bad archive"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyArtifact(path, "7eb1b167b729815b470e88d85cc1dbcb5d16bfbe73af248c9ed20cfbc4de060b"); err == nil || !strings.Contains(err.Error(), "checksum drift") {
		t.Fatalf("modified downloaded bytes accepted: %v", err)
	}
}

func TestVerifiedEntriesRequireDownloadedBytes(t *testing.T) {
	dir := t.TempDir()
	entry := Entry{Component: "Buf CLI/darwin-arm64", Expected: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", Actual: "not_downloaded_by_validator", Status: "unverified_binary"}
	entries := []Entry{entry}
	if err := verifyDownloadedEntries(entries, dir, "darwin-arm64"); err == nil {
		t.Fatal("missing archive accepted")
	}
	path := filepath.Join(dir, "buf-Darwin-arm64.tar.gz")
	if err := os.WriteFile(path, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyDownloadedEntries(entries, dir, "darwin-arm64"); err == nil || !strings.Contains(err.Error(), "verified 1 of 16") {
		t.Fatalf("incomplete CLI set accepted: %v", err)
	}
	if entries[0].Actual != entry.Expected || entries[0].Status != "pass" {
		t.Fatalf("missing byte evidence: %+v", entries[0])
	}
	if err := os.WriteFile(path, []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	entries[0] = entry
	if err := verifyDownloadedEntries(entries, dir, "darwin-arm64"); err == nil || !strings.Contains(err.Error(), "checksum drift") {
		t.Fatalf("tampered archive accepted: %v", err)
	}
}

func evidenceRepository(t *testing.T, exclude string) string {
	t.Helper()
	skipWithoutCIWorkflow(t)
	root := fixture(t)
	for _, path := range []string{"ci/version-check/contract.go", "ci/version-check/main.go", "ci/version-check/contract_test.go", ".github/workflows/ci.yml", "scripts/provision_toolchain.sh", "scripts/test_k8s_compat.sh", "Makefile"} {
		data, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		destination := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(destination, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		command := exec.Command("git", append([]string{"-C", root}, args...)...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("init", "-q")
	for _, path := range append(append([]string{}, contractFiles...), implementationFiles...) {
		if path != exclude {
			git("add", "--", path)
		}
	}
	git("-c", "user.name=T01 Test", "-c", "user.email=t01@example.invalid", "commit", "-qm", "test fixture")
	return root
}

func TestImplementationCommitBinding(t *testing.T) {
	root := evidenceRepository(t, "ci/version-check/main.go")
	commit, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	hashes, files, bound, err := collectFileEvidence(root, strings.TrimSpace(string(commit)))
	if err != nil {
		t.Fatal(err)
	}
	wantFiles := []string{".github/workflows/ci.yml", ".nvmrc", ".tool-versions", "Makefile", "ci/checksums.lock", "ci/version-check/contract.go", "ci/version-check/contract_test.go", "ci/version-check/main.go", "deploy/images.lock", "deploy/local/Dockerfile.demo-agent", "deploy/toolchain.toml", "examples/attach-langgraph/requirements.in", "examples/attach-langgraph/requirements.lock", "go.mod", "package.json", "pnpm-lock.yaml", "scripts/provision_toolchain.sh", "scripts/test_k8s_compat.sh"}
	if bound || len(files) != len(wantFiles) || hashes["ci/version-check/main.go"] == "" {
		t.Fatalf("untracked verifier mislabeled as committed: bound=%v files=%v hashes=%v", bound, files, hashes)
	}
	for i, file := range files {
		if file.Path != wantFiles[i] {
			t.Fatalf("nondeterministic source list: %v", files)
		}
		if file.Path == "ci/version-check/main.go" && (file.Status != "untracked" || file.HEADBlob != "" || file.SHA256 == "") {
			t.Fatalf("untracked executable not recorded: %+v", file)
		}
	}
	git := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("add", "--", "ci/version-check/main.go")
	git("-c", "user.name=T01 Test", "-c", "user.email=t01@example.invalid", "commit", "-qm", "bind verifier")
	commit, err = exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, files, bound, err = collectFileEvidence(root, strings.TrimSpace(string(commit)))
	if err != nil || !bound {
		t.Fatalf("identical HEAD blobs rejected: bound=%v error=%v files=%v", bound, err, files)
	}
	for _, file := range files {
		if file.Status != "committed_match" || file.HEADBlob == "" || file.HEADBlob != file.WorkingBlob {
			t.Fatalf("file not bound to HEAD: %+v", file)
		}
	}
	replace(t, root, "ci/version-check/main.go", "package main", "package main // changed")
	_, files, bound, err = collectFileEvidence(root, strings.TrimSpace(string(commit)))
	if err != nil || bound {
		t.Fatalf("dirty verifier accepted: bound=%v error=%v", bound, err)
	}
	for _, file := range files {
		if file.Path == "ci/version-check/main.go" && (file.Status != "modified" || file.HEADBlob == file.WorkingBlob) {
			t.Fatalf("modified executable not recorded: %+v", file)
		}
	}
}

func TestReportCompositionResolvesOnlyApprovedExternalImages(t *testing.T) {
	root := evidenceRepository(t, "")
	entries, err := Validate(root, filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	versions, images, identity, err := contract(filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	// the Python runtime of the demo agent image is the nineteenth external image.
	wantNames := []string{"Apache Kafka", "ClamAV malware scanner", "ClickHouse", "Distroless static runtime", "Envoy", "Go builder", "Kyverno controller", "Node.js", "OIDC mock", "OTel Collector Contrib", "Open Policy Agent", "PostgreSQL", "Python runtime", "SPIRE agent", "SPIRE controller manager", "SPIRE server", "Temporal Server", "Valkey", "kind node image"}
	refs := make(map[string]string, 19)
	for _, name := range wantNames[:18] {
		refs[images[name]] = images[name][len(images[name])-64:]
	}
	refs[versions["kind node image"]] = versions["kind node image"][len(versions["kind node image"])-64:]
	seen := map[string]bool{}
	resolver := func(ref string) (string, error) {
		if strings.Contains(ref, "quay.io/minio") {
			t.Fatalf("historical Quay image requested: %s", ref)
		}
		sha, ok := refs[ref]
		if !ok || seen[ref] {
			t.Fatalf("unexpected or duplicate external reference: %s", ref)
		}
		seen[ref] = true
		return sha, nil
	}
	report, err := composeReport(root, entries, versions, images, identity, map[string]string{"go": "go1.27.5"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 19 || report.ExternalImageCount != 19 || !reflect.DeepEqual(report.ExternalImages, wantNames) {
		t.Fatalf("incomplete external set: called=%d report=%v", len(seen), report.ExternalImages)
	}
	if report.SourceFixture["Tag object"] != "01ce918d8279a20e4706b96a64396146894adee4" || report.SourceFixture["Peeled commit"] != "07c3a429bfed433e49018cb0f78a52145d4bedeb" {
		t.Fatalf("wrong source identity: %v", report.SourceFixture)
	}
	identityOnly, external := 0, 0
	for _, entry := range report.Entries {
		if entry.Status == "identity_only" {
			identityOnly++
		}
		if entry.Source == "official registry digest-qualified manifest" && entry.Status == "pass" {
			external++
		}
	}
	if identityOnly != 5 || external != 19 || !strings.Contains(report.GateStatus, "source_fixture") || !strings.Contains(report.GateStatus, "chart") || !strings.Contains(report.GateStatus, "qa") {
		t.Fatalf("report overstates fixture or loses images: identity=%d external=%d status=%s", identityOnly, external, report.GateStatus)
	}
	if report.ImplementationStatus != "commit_bound" || report.AcceptanceDecision != "pending_qa_review" {
		t.Fatalf("committed fixture not identified: %s / %s", report.ImplementationStatus, report.AcceptanceDecision)
	}
	for _, name := range append(append([]string{}, contractFiles...), implementationFiles...) {
		if report.Hashes[name] == "" {
			t.Fatalf("source or manifest SHA256 omitted: %s", name)
		}
	}
	replace(t, root, "ci/version-check/main.go", "package main", "package main // changed")
	seen = map[string]bool{}
	provisional, err := composeReport(root, entries, versions, images, identity, map[string]string{"go": "go1.27.5"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if provisional.ImplementationStatus != "provisional_uncommitted" || provisional.AcceptanceDecision != "provisional_uncommitted" || !strings.HasPrefix(provisional.GateStatus, "provisional_uncommitted_") {
		t.Fatalf("dirty report appeared QA-ready: %s / %s / %s", provisional.ImplementationStatus, provisional.AcceptanceDecision, provisional.GateStatus)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(encoded) || !strings.Contains(string(encoded), "external_images_resolved") {
		t.Fatalf("report JSON missing image evidence: %s", encoded)
	}
}

func TestVersionContractAcceptsPinnedEnvoyExtProcGraph(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("approved Envoy ext_proc graph rejected: %v", err)
	}
}

func TestVersionContractRejectsEnvoyExtProcModuleDrift(t *testing.T) {
	for module, version := range map[string]string{
		"github.com/envoyproxy/go-control-plane/envoy": "v1.39.0",
		"google.golang.org/grpc":                       "v1.83.2",
	} {
		t.Run(module, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "go.mod", "\t"+module+" "+version+"\n", "\t"+module+" v0.0.0\n")
			assertRejects(t, root, module)
		})
	}
}

func TestVersionContractRejectsGRPCDemotedToIndirect(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "\tgoogle.golang.org/grpc v1.83.2\n", "\tgoogle.golang.org/grpc v1.83.2 // indirect\n")
	assertRejects(t, root, "google.golang.org/grpc")
}

// klauspost/compress is promoted from
// indirect to direct at the version it already had (the data-plane bundle loader's zstd
// decoder). Demoting it again, or moving its version, is rejected.
func TestVersionContractAcceptsDirectKlauspostCompress(t *testing.T) {
	root := fixture(t)
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "\tgithub.com/klauspost/compress v1.20.5\n") {
		t.Fatal("go.mod does not require github.com/klauspost/compress v1.20.5 directly")
	}
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatalf("direct klauspost/compress rejected: %v", err)
	}
}

func TestVersionContractRejectsKlauspostCompressDemotedToIndirect(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "\tgithub.com/klauspost/compress v1.20.5\n", "\tgithub.com/klauspost/compress v1.20.5 // indirect\n")
	assertRejects(t, root, "github.com/klauspost/compress")
}

func TestVersionContractRejectsKlauspostCompressDrift(t *testing.T) {
	root := fixture(t)
	replace(t, root, "go.mod", "\tgithub.com/klauspost/compress v1.20.5\n", "\tgithub.com/klauspost/compress v1.20.4\n")
	assertRejects(t, root, "github.com/klauspost/compress")
}

// gosec, gitleaks, govulncheck and OWASP ZAP are pinned to
// publisher-verified releases. These tests mutate one pin at a time and require rejection.
func TestVersionContractAcceptsScannerPins(t *testing.T) {
	root := fixture(t)
	entries, err := Validate(root, filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatalf("approved scanner pins rejected: %v", err)
	}
	versions, _, _, err := contract(filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]string{"gosec": "2.29.0", "gitleaks": "8.30.1", "govulncheck": "1.8.0", "OWASP ZAP": "2.17.0"} {
		if versions[name] != version {
			t.Fatalf("%s pin = %q, want %q", name, versions[name], version)
		}
	}
	for _, key := range []string{"gosec/darwin-arm64", "gosec/linux-amd64", "gosec/linux-arm64", "gitleaks/darwin-arm64", "gitleaks/linux-amd64", "gitleaks/linux-arm64"} {
		found := false
		for _, entry := range entries {
			if entry.Component == key && entry.Status == "unverified_binary" && checksum.MatchString(entry.SHA256) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing checksum entry for %s", key)
		}
	}
}

func TestContractRejectsMissingScannerRow(t *testing.T) {
	for _, row := range []string{"\"gosec\" = \"2.29.0\"", "\"gitleaks\" = \"8.30.1\"", "\"govulncheck\" = \"1.8.0\"", "\"OWASP ZAP\" = \"2.17.0\""} {
		t.Run(row, func(t *testing.T) {
			root := fixture(t)
			name := strings.Split(row, `"`)[1]
			replace(t, root, toolchainpin.Path, row, "\"Removed scanner\" = \"1.0.0\"")
			assertRejects(t, root, name)
		})
	}
}

func TestContractRejectsScannerPinDrift(t *testing.T) {
	zapImageLine := "\"image\" = \"docker.io/zaproxy/zap-stable:2.17.0@sha256:781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef\"\n"
	for _, mutation := range []struct{ name, original, changed, errorText string }{
		{"gosec version", "\"gosec\" = \"2.29.0\"", "\"gosec\" = \"2.29.1\"", "gosec"},
		{"gitleaks version", "\"gitleaks\" = \"8.30.1\"", "\"gitleaks\" = \"8.30.0\"", "gitleaks"},
		{"gosec publisher checksum file", "defad574c673241264dc89f21678fffec3770026279d3948cfb13ee96203daab", strings.Repeat("0", 64), "gosec"},
		{"govulncheck module sum", "h1:clG4qBU6zH5VKjti8n5j8BBuYzoSha392xXMkXS351U=", "h1:AAAAqBU6zH5VKjti8n5j8BBuYzoSha392xXMkXS351U=", "govulncheck"},
		{"govulncheck origin commit", "709015412431dd2b5b28a53c06c70bc02d49074c", strings.Repeat("0", 40), "govulncheck"},
		{"zap digest", "781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef", strings.Repeat("1", 64), "OWASP ZAP"},
		{"zap floating tag", "docker.io/zaproxy/zap-stable:2.17.0@sha256:", "docker.io/zaproxy/zap-stable:stable@sha256:", "OWASP ZAP"},
		{"zap extra field", zapImageLine, zapImageLine + "\"tag\" = \"stable\"\n", "OWASP ZAP"},
		{"govulncheck install field removed", "\"install\" = \"golang.org/x/vuln/cmd/govulncheck@v1.8.0\"\n", "", "govulncheck"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, toolchainpin.Path, mutation.original, mutation.changed)
			assertRejects(t, root, mutation.errorText)
		})
	}
}

func TestChecksumLockRejectsScannerChecksumDriftAndMissingPlatform(t *testing.T) {
	for _, mutation := range []struct{ name, original, changed, errorText string }{
		{"gosec drift", "6431b119741c1f4a50fdfcf94e782e16b9e642afc8c7fa9b5d39d48bf3003095", strings.Repeat("0", 64), "unverified checksum for gosec/linux-amd64"},
		{"gitleaks drift", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", strings.Repeat("0", 64), "unverified checksum for gitleaks/linux-arm64"},
		{"gitleaks missing", "gitleaks 8.30.1 darwin-arm64 b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1\n", "", "missing gitleaks/darwin-arm64"},
		{"gosec untrusted publisher", "https://api.github.com/repos/securego/gosec/releases/tags/v2.29.0\ngosec 2.29.0 linux-amd64", "https://example.com/gosec\ngosec 2.29.0 linux-amd64", "untrusted publisher for gosec/darwin-arm64"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			root := fixture(t)
			replace(t, root, "ci/checksums.lock", mutation.original, mutation.changed)
			assertRejects(t, root, mutation.errorText)
		})
	}
}

func TestScannerImageIsNotADeployImage(t *testing.T) {
	root := fixture(t)
	replace(t, root, "deploy/images.lock", "Apache Kafka ", "OWASP ZAP docker.io/zaproxy/zap-stable:2.17.0@sha256:781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef\nApache Kafka ")
	assertRejects(t, root, "deploy/images.lock: unapproved OWASP ZAP")
}

func TestObservedScannerVersionsRequireExactToken(t *testing.T) {
	for _, test := range []struct {
		name, tool, expected, output string
		args                         []string
		accept                       bool
	}{
		{"gosec real multiline", "gosec", "2.29.0", "Version: 2.29.0\nGit tag: v2.29.0\nBuild date: 2026-08-26T08:27:32Z", []string{"-version"}, true},
		{"gosec near-match", "gosec", "2.29.0", "Version: 2.29.01\nGit tag: v2.29.0", []string{"-version"}, false},
		{"gosec wrong field", "gosec", "2.29.0", "Version: 2.28.0\nGit tag: v2.29.0", []string{"-version"}, false},
		{"gitleaks exact", "gitleaks", "8.30.1", "8.30.1", []string{"version"}, true},
		{"gitleaks longer patch", "gitleaks", "8.30.1", "8.30.10", []string{"version"}, false},
		{"gitleaks prefixed", "gitleaks", "8.30.1", "v8.30.1", []string{"version"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), test.tool)
			if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s\\n' '"+test.output+"'\n"), 0755); err != nil {
				t.Fatal(err)
			}
			actual, err := probeTool(path, test.args, test.expected)
			if test.accept && (err != nil || actual != test.output) {
				t.Fatalf("pinned version rejected: %q %v", actual, err)
			}
			if !test.accept && (err == nil || !strings.Contains(err.Error(), "version drift")) {
				t.Fatalf("version drift accepted or wrong error: %q %v", actual, err)
			}
		})
	}
}

// the ClickHouse 26.8.18.2 pin is an approved image; removing either
// row, dropping the lock row alone, or changing its digest is rejected.
const (
	clickhouseImageRow   = "\"ClickHouse\" = \"docker.io/clickhouse/clickhouse-server:26.8.18.2@sha256:d97c9867f770fab06113bfe82f2cd17dcc9535f0773972469a2464b4fefc6a48\"\n"
	clickhouseLockRow    = "ClickHouse docker.io/clickhouse/clickhouse-server:26.8.18.2@sha256:d97c9867f770fab06113bfe82f2cd17dcc9535f0773972469a2464b4fefc6a48\n"
	clickhouseVersionRow = "\"ClickHouse\" = \"26.8.18.2\""
)

func TestVersionContractAcceptsClickHousePin(t *testing.T) {
	root := fixture(t)
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatal(err)
	}
	for file, row := range map[string]string{toolchainpin.Path: clickhouseImageRow, "deploy/images.lock": clickhouseLockRow} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), row) {
			t.Fatalf("%s lacks the ClickHouse pin row", file)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), clickhouseVersionRow) {
		t.Fatal("the pin file lacks the ClickHouse version row")
	}
}

func TestVersionContractRejectsMissingClickHouse(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, clickhouseImageRow, "")
	replace(t, root, "deploy/images.lock", clickhouseLockRow, "")
	assertRejects(t, root, "missing approved image: ClickHouse")

	root = fixture(t)
	replace(t, root, "deploy/images.lock", clickhouseLockRow, "")
	assertRejects(t, root, "deploy/images.lock: missing ClickHouse")

	root = fixture(t)
	replace(t, root, "deploy/images.lock", clickhouseLockRow, strings.Replace(clickhouseLockRow, "d97c9867", "d97c9868", 1))
	assertRejects(t, root, "ClickHouse")

	root = fixture(t)
	replace(t, root, toolchainpin.Path, clickhouseImageRow, strings.Replace(clickhouseImageRow, "@sha256:d97c9867f770fab06113bfe82f2cd17dcc9535f0773972469a2464b4fefc6a48", "", 1))
	assertRejects(t, root, "ClickHouse")
}

// the Python runtime image and LangGraph are approved for the demo agent
// image only. The contract rows, the image lock, the Dockerfile's base image, requirements.in and
// the hashed requirements.lock must agree; a lock line that is not an exact, hashed requirement,
// or that carries a pip option, is rejected.
const (
	pythonImageRef      = "docker.io/library/python:3.14.8-slim-trixie@sha256:a2b82f3c48559aa0a8446d9af49826b6e2b2016f4cd2afabfe6013ec53729170"
	pythonImageRow      = "\"Python runtime\" = \"" + pythonImageRef + "\"\n"
	pythonLockRow       = "Python runtime " + pythonImageRef + "\n"
	pythonVersionRow    = "\"Python\" = \"3.14.8\""
	langgraphVersionRow = "\"LangGraph\" = \"1.2.14\""
	langgraphLockLine   = "langgraph==1.2.14 \\\n    --hash=sha256:"
)

func TestVersionContractAcceptsDemoAgentPins(t *testing.T) {
	root := fixture(t)
	entries, err := Validate(root, filepath.Join(root, toolchainpin.Path))
	if err != nil {
		t.Fatal(err)
	}
	for file, fragments := range map[string][]string{
		toolchainpin.Path:     {pythonImageRow, pythonVersionRow, langgraphVersionRow},
		"deploy/images.lock":  {pythonLockRow},
		demoAgentDockerfile:   {"FROM " + pythonImageRef + " AS deps\n", "\nFROM deps AS test\n", "\nFROM " + pythonImageRef + "\n", "pip install --no-cache-dir --require-hashes --no-deps --only-binary=:all:"},
		demoAgentRequirements: {"\nlanggraph==1.2.14\n"},
		demoAgentLock:         {langgraphLockLine, "# Image: " + pythonImageRef + "\n"},
	} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, fragment := range fragments {
			if !strings.Contains(string(data), fragment) {
				t.Fatalf("%s lacks %q", file, fragment)
			}
		}
	}
	// One comparison per materialization: the two external FROM lines (image and interpreter
	// version each), the lock's image line, requirements.in and the lock's langgraph line.
	want := map[string]int{
		demoAgentImage + " in " + demoAgentDockerfile: 2, demoAgentPython + " in " + demoAgentDockerfile: 2, demoAgentImage + " in " + demoAgentLock: 1,
		demoAgentFramework + " in " + demoAgentRequirements: 1, demoAgentFramework + " in " + demoAgentLock: 1, demoAgentImage + " in deploy/images.lock": 1,
	}
	got := map[string]int{}
	for _, entry := range entries {
		key := entry.Component + " in " + entry.Source
		if _, tracked := want[key]; tracked {
			if entry.Status != "pass" || entry.Expected != entry.Actual || entry.Expected == "" {
				t.Fatalf("entry not passing: %+v", entry)
			}
			got[key]++
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("demo agent comparisons: got %v want %v", got, want)
	}
	// The lock holds only exact requirements, each with at least one SHA-256.
	data, err := os.ReadFile(filepath.Join(root, demoAgentLock))
	if err != nil {
		t.Fatal(err)
	}
	requirements := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "    --hash=sha256:") {
			requirements++
			if !regexp.MustCompile("^[a-z0-9][a-z0-9-]*==[0-9][A-Za-z0-9.!+_-]* \\\\$").MatchString(line) {
				t.Fatalf("lock line is not a requirement followed by its hashes: %q", line)
			}
		}
	}
	if requirements != 38 {
		t.Fatalf("lock holds %d requirements, want 38", requirements)
	}
}

func TestVersionContractRejectsMissingOrChangedDemoAgentPins(t *testing.T) {
	changedDigest := strings.Replace(pythonImageRef, "a2b82f3c", "a2b82f3d", 1)
	for _, test := range []struct {
		name, file, old, next, want string
	}{
		{"image row removed", toolchainpin.Path, pythonImageRow, "", "missing approved image: Python runtime"},
		{"image lock row removed", "deploy/images.lock", pythonLockRow, "", "deploy/images.lock: missing Python runtime"},
		{"image lock digest changed", "deploy/images.lock", pythonLockRow, "Python runtime " + changedDigest + "\n", "Python runtime in deploy/images.lock"},
		{"image row without digest", toolchainpin.Path, pythonImageRow, strings.Replace(pythonImageRow, pythonImageRef[strings.Index(pythonImageRef, "@"):], "", 1), "Python runtime: missing immutable image digest"},
		{"python version row removed", toolchainpin.Path, pythonVersionRow, "\"Removed\" = \"3.14.8\"", "missing approved contract entry: Python"},
		{"python version row floating", toolchainpin.Path, pythonVersionRow, "\"Python\" = \"3.14\"", "Python in " + demoAgentDockerfile},
		{"python version row drifted", toolchainpin.Path, pythonVersionRow, "\"Python\" = \"3.14.7\"", "Python in " + demoAgentDockerfile},
		{"langgraph version row removed", toolchainpin.Path, langgraphVersionRow, "\"Removed\" = \"1.2.14\"", "missing approved contract entry: LangGraph"},
		{"langgraph version row ranged", toolchainpin.Path, langgraphVersionRow, "\"LangGraph\" = \">=1.2\"", "LangGraph: floating or invalid version"},
		{"langgraph version row drifted", toolchainpin.Path, langgraphVersionRow, "\"LangGraph\" = \"1.2.13\"", "LangGraph in " + demoAgentRequirements},
		{"dockerfile on another digest", demoAgentDockerfile, "FROM " + pythonImageRef + " AS deps", "FROM " + changedDigest + " AS deps", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile runtime on a tag only", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\nFROM docker.io/library/python:3.14.8-slim-trixie\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile on another image", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\nFROM docker.io/library/debian:trixie-slim\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile external stage with a platform flag on another image", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\nFROM --platform=linux/amd64 docker.io/library/python:latest AS late\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile lower-case from", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\nfrom docker.io/library/python:latest\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile indented from", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\n  FROM docker.io/library/python:latest\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile tab-indented from", demoAgentDockerfile, "\nFROM " + pythonImageRef + "\n", "\n\tFROM\tdocker.io/library/python:latest\n", "Python runtime in " + demoAgentDockerfile},
		{"dockerfile malformed from", demoAgentDockerfile, "\nFROM deps AS test\n", "\nFROM deps AS test extra\n", demoAgentDockerfile + ": malformed FROM line"},
		{"dockerfile copy from an unpinned image", demoAgentDockerfile, "COPY --from=deps /opt/demo-agent/site", "COPY --from=docker.io/library/python:latest /opt/demo-agent/site", demoAgentDockerfile + ": --from names neither a stage"},
		{"dockerfile copy from a later stage", demoAgentDockerfile, "COPY --from=deps /opt/demo-agent/site", "COPY --from=late /opt/demo-agent/site", demoAgentDockerfile + ": --from names neither a stage"},
		{"dockerfile run mount from an unpinned image", demoAgentDockerfile, "\nENV PIP_DISABLE_PIP_VERSION_CHECK", "\nRUN --mount=type=bind,from=docker.io/library/python:latest,target=/x true\nENV PIP_DISABLE_PIP_VERSION_CHECK", demoAgentDockerfile + ": --from names neither a stage"},
		{"requirements.in ranged", demoAgentRequirements, "\nlanggraph==1.2.14\n", "\nlanggraph>=1.2.14\n", demoAgentRequirements + ": expected exactly one requirement"},
		{"requirements.in second requirement", demoAgentRequirements, "\nlanggraph==1.2.14\n", "\nlanggraph==1.2.14\nlangchain==1.0.0\n", demoAgentRequirements + ": expected exactly one requirement"},
		{"requirements.in drifted", demoAgentRequirements, "\nlanggraph==1.2.14\n", "\nlanggraph==1.2.13\n", "LangGraph in " + demoAgentRequirements},
		{"lock langgraph drifted", demoAgentLock, "\nlanggraph==1.2.14 \\\n", "\nlanggraph==1.2.13 \\\n", "LangGraph in " + demoAgentLock},
		{"lock langgraph removed", demoAgentLock, "\nlanggraph==1.2.14 \\\n", "\nlanggraph-other==1.2.14 \\\n", demoAgentLock + ": missing langgraph"},
		{"lock made in another image", demoAgentLock, "# Image: " + pythonImageRef, "# Image: " + changedDigest, "Python runtime in " + demoAgentLock},
		{"lock without its image line", demoAgentLock, "# Image: " + pythonImageRef + "\n", "", "Python runtime in " + demoAgentLock},
		{"lock requirement without a hash", demoAgentLock, "\n# Generated by", "\nunhashed==1.0.0\n# Generated by", demoAgentLock + ": requirement without a sha256 hash: unhashed"},
		{"lock requirement with a range", demoAgentLock, "\n# Generated by", "\nranged>=1.0.0\n# Generated by", demoAgentLock + ": not an exact hashed requirement: ranged>=1.0.0"},
		{"lock requirement by url", demoAgentLock, "\n# Generated by", "\nwheel @ https://example.invalid/wheel-1.0-py3-none-any.whl\n# Generated by", demoAgentLock + ": not an exact hashed requirement: wheel"},
		{"lock requirement with an md5 hash", demoAgentLock, "\n# Generated by", "\nweak==1.0.0 --hash=md5:d41d8cd98f00b204e9800998ecf8427e\n# Generated by", demoAgentLock + ": not an exact hashed requirement: weak==1.0.0"},
		{"lock with an index option", demoAgentLock, "\n# Generated by", "\n--extra-index-url https://example.invalid/simple\n# Generated by", demoAgentLock + ": pip option not allowed: --extra-index-url"},
		{"lock with a nested file", demoAgentLock, "\n# Generated by", "\n-r other.txt\n# Generated by", demoAgentLock + ": pip option not allowed: -r"},
		{"lock with an editable install", demoAgentLock, "\n# Generated by", "\n-e git+https://example.invalid/repo.git\n# Generated by", demoAgentLock + ": pip option not allowed: -e"},
		{"lock with a duplicate", demoAgentLock, "\nlanggraph==1.2.14 \\\n", "\nlanggraph==1.2.14 --hash=sha256:" + strings.Repeat("0", 64) + "\nlanggraph==1.2.14 \\\n", demoAgentLock + ": duplicate langgraph"},
		{"lock with a comment that cuts the hashes", demoAgentLock, "\nlanggraph==1.2.14 \\\n", "\nlanggraph==1.2.14 \\\n# a comment ends the requirement for pip\n", demoAgentLock + ": comment inside a requirement"},
		{"lock with an unterminated requirement", demoAgentLock, "\n# Generated by", "\n# Generated by", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := fixture(t)
			if test.want == "" {
				path := filepath.Join(root, demoAgentLock)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(data, []byte("open==1.0.0 \\")...), 0644); err != nil {
					t.Fatal(err)
				}
				assertRejects(t, root, demoAgentLock+": unterminated requirement")
				return
			}
			contents, err := os.ReadFile(filepath.Join(root, test.file))
			if err != nil {
				t.Fatal(err)
			}
			old := test.old
			if strings.HasPrefix(old, "\n# Generated by") {
				// The lock starts with its header line: anchor the insertion at the start of the file.
				if !strings.HasPrefix(string(contents), "# Generated by") {
					t.Fatalf("%s does not start with its header", test.file)
				}
				if err := os.WriteFile(filepath.Join(root, test.file), []byte(strings.TrimPrefix(test.next, "\n")+strings.TrimPrefix(string(contents), "# Generated by")), 0644); err != nil {
					t.Fatal(err)
				}
			} else {
				replace(t, root, test.file, old, test.next)
			}
			assertRejects(t, root, test.want)
		})
	}
}

// Forms Docker accepts that must not be rejected: a platform flag and an upper-case stage name on a
// declared stage, a COPY --from and a RUN --mount=from naming a declared stage or a pinned image.
func TestVersionContractAcceptsDemoAgentFromForms(t *testing.T) {
	root := fixture(t)
	replace(t, root, demoAgentDockerfile, "\nFROM deps AS test\n", "\n\tfrom --platform=linux/arm64 DEPS as Test\n")
	replace(t, root, demoAgentDockerfile, "COPY --from=deps /opt/demo-agent/site", "COPY --chown=0:0 --from=deps /opt/demo-agent/site")
	replace(t, root, demoAgentDockerfile, "\nENV PIP_DISABLE_PIP_VERSION_CHECK", "\nRUN --mount=type=bind,from=deps,target=/x true\nCOPY --from="+pythonImageRef+" /etc/hostname /x\nENV PIP_DISABLE_PIP_VERSION_CHECK")
	if _, err := Validate(root, filepath.Join(root, toolchainpin.Path)); err != nil {
		t.Fatal(err)
	}
}

func TestVersionContractRejectsMissingDemoAgentFiles(t *testing.T) {
	for _, file := range []string{demoAgentDockerfile, demoAgentRequirements, demoAgentLock} {
		root := fixture(t)
		if err := os.Remove(filepath.Join(root, file)); err != nil {
			t.Fatal(err)
		}
		assertRejects(t, root, file)
	}
}

func TestContractRejectsUnknownTable(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, toolchainpin.Path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("\n[extra]\n\"a\" = \"b\"\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	assertRejects(t, root, "unknown pin table [extra]")
}

func TestContractRejectsMalformedPinFile(t *testing.T) {
	root := fixture(t)
	replace(t, root, toolchainpin.Path, "\"Go\" = \"1.27.5\"\n\"Node.js\"", "Go = \"1.27.5\"\n\"Node.js\"")
	assertRejects(t, root, "toolchainpin: line")
}

func TestMarkdownContractFlagReadsThePinFile(t *testing.T) {
	var notice bytes.Buffer
	if got := contractFlag("docs/versions.md", &notice); got != toolchainpin.Path {
		t.Fatalf("contractFlag(.md) = %q, want %q", got, toolchainpin.Path)
	}
	want := "version-check: --contract docs/versions.md is a markdown document; reading " + toolchainpin.Path + " instead\n"
	if notice.String() != want {
		t.Fatalf("notice = %q, want %q", notice.String(), want)
	}
	for _, value := range []string{toolchainpin.Path, "other/pins.toml"} {
		notice.Reset()
		if got := contractFlag(value, &notice); got != value || notice.Len() != 0 {
			t.Fatalf("contractFlag(%q) = %q with notice %q, want the value and no notice", value, got, notice.String())
		}
	}
}
