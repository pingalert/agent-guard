package contracts

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestBufBreakingGate(t *testing.T) {
	bufBinary := os.Getenv("CONTRACT_BUF_BIN")
	if bufBinary == "" {
		t.Skip("set CONTRACT_BUF_BIN to the pinned Buf 1.73.0 binary to run the Git baseline integration test")
	}
	bufVersion, err := exec.Command(bufBinary, "--version").CombinedOutput()
	if err != nil || strings.TrimSpace(string(bufVersion)) != "1.73.0" {
		t.Fatalf("expected pinned Buf 1.73.0: %v %s", err, bufVersion)
	}
	workflow, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var ci struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &ci); err != nil {
		t.Fatal(err)
	}
	step := ""
	for _, candidate := range ci.Jobs["contracts"].Steps {
		if candidate.Name == "Reject breaking v1 changes after initial bootstrap" {
			step = candidate.Run
		}
	}
	if step == "" {
		t.Fatal("contracts breaking step missing from CI")
	}

	for _, scenario := range []struct {
		name, baseline, change, expected string
		wantFailure                      bool
		deleteLocalMain                  bool
	}{
		{name: "missing origin/main fails closed", baseline: "missing", expected: "Missing refs/remotes/origin/main", wantFailure: true},
		{name: "genuine initial-v1 exception", baseline: "empty", expected: "Initial v1 bootstrap exception", deleteLocalMain: true},
		{name: "proto without module fails closed", baseline: "proto-only", expected: "proto files without buf.yaml", wantFailure: true},
		{name: "unchanged v1 baseline passes", baseline: "v1"},
		{name: "field removal fails against main", baseline: "v1", change: "removal", expected: "Previously present field", wantFailure: true},
		{name: "field removal with no local main fails against fetched main", baseline: "v1", change: "removal", expected: "Previously present field", wantFailure: true, deleteLocalMain: true},
		{name: "number reuse fails against main", baseline: "v1", change: "reuse", expected: "changed type", wantFailure: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			repo := disposableContractRepo(t, scenario.baseline, scenario.change, scenario.deleteLocalMain)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "bash", "-e", "-o", "pipefail", "-c", step)
			command.Dir = repo
			command.Env = append(os.Environ(), "VERSION_CHECK_HOME="+filepath.Dir(filepath.Dir(bufBinary)), "PATH="+filepath.Dir(bufBinary)+":"+os.Getenv("PATH"))
			output, err := command.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if scenario.wantFailure != (err != nil) || scenario.expected != "" && !strings.Contains(string(output), scenario.expected) {
				t.Fatalf("breaking gate: err=%v, output=%s; expected failure=%t and marker %q", err, output, scenario.wantFailure, scenario.expected)
			}
			if got := strings.Count(string(output), "Initial v1 bootstrap exception"); got != 0 && !(scenario.baseline == "empty" && got == 1) {
				t.Fatalf("bootstrap exception outside exact initial case: %s", output)
			}
			if scenario.deleteLocalMain {
				main := gitOutput(t, repo, "rev-parse", "refs/heads/main")
				remoteMain := gitOutput(t, repo, "rev-parse", "refs/remotes/origin/main")
				if main != remoteMain {
					t.Fatalf("local main %s differs from verified remote %s", main, remoteMain)
				}
			}
		})
	}
}

func disposableContractRepo(t *testing.T, baseline, change string, deleteLocalMain bool) string {
	t.Helper()
	root := t.TempDir()
	repo, remote := filepath.Join(root, "checkout"), filepath.Join(root, "origin.git")
	if err := os.Mkdir(repo, 0755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-b", "main")
	writeContractFixture(t, repo, "README.md", "disposable contract fixture\n")
	if baseline == "v1" || baseline == "proto-only" {
		writeContractFixture(t, repo, "proto/platform/v1/envelope.proto", contractBaseline)
	}
	if baseline == "v1" {
		writeContractFixture(t, repo, "buf.yaml", contractBufConfig)
	}
	if baseline != "missing" {
		gitIn(t, repo, "add", ".")
		gitIn(t, repo, "-c", "user.name=Contract Test", "-c", "user.email=contract@example.invalid", "commit", "-m", "test baseline")
		gitIn(t, root, "init", "--bare", "-b", "main", remote)
		gitIn(t, repo, "remote", "add", "origin", remote)
		gitIn(t, repo, "push", "origin", "main")
		gitIn(t, repo, "fetch", "origin", "main")
	}
	gitIn(t, repo, "switch", "-c", "feature")
	if deleteLocalMain {
		gitIn(t, repo, "branch", "-D", "main")
	}
	writeContractFixture(t, repo, "buf.yaml", contractBufConfig)
	proto := contractBaseline
	switch change {
	case "removal":
		proto = strings.Replace(proto, "  string resource_id = 2;\n", "", 1)
	case "reuse":
		proto = strings.Replace(proto, "  string resource_id = 2;", "  bytes alternative = 2;", 1)
	}
	writeContractFixture(t, repo, "proto/platform/v1/envelope.proto", proto)
	return repo
}

const contractBufConfig = "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use:\n    - FILE\n"
const contractBaseline = "syntax = \"proto3\";\npackage platform.v1;\nmessage ActionEnvelopeV1 {\n  string tenant_id = 1;\n  string resource_id = 2;\n}\n"

func writeContractFixture(t *testing.T, root, name, contents string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
}

func gitIn(t *testing.T, root string, arguments ...string) {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", root}, arguments...)...)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", arguments, err, output)
	}
}

func gitOutput(t *testing.T, root string, arguments ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", root}, arguments...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", arguments, err, output)
	}
	return strings.TrimSpace(string(output))
}
