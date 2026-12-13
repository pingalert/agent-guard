package edition

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// an official release image never accepts a development licence, so no release build site carries the Go
// tag devlicence, and the local compose build of control-api does. Each file is read by a literal readRepoFile call
// so the test-scope guard sees every read.

// TestReleaseBuildSitesOmitDevLicenceTag: the release Dockerfiles, release.yml and the supply-chain script carry no
// tag, no GOFLAGS and no build argument, and never point at the tagged local Dockerfile. A tree without release.yml
// (a public export ships none) checks the other build sites; the repository that has it always checks it too.
func TestReleaseBuildSitesOmitDevLicenceTag(t *testing.T) {
	files := map[string]string{
		"Dockerfile":                               string(readRepoFile(t, "Dockerfile")),
		"deploy/images/tool-gw.Dockerfile":         string(readRepoFile(t, "deploy/images/tool-gw.Dockerfile")),
		"deploy/images/worker-temporal.Dockerfile": string(readRepoFile(t, "deploy/images/worker-temporal.Dockerfile")),
		"ci/supply-chain/test_supply_chain.sh":     string(readRepoFile(t, "ci/supply-chain/test_supply_chain.sh")),
	}
	release, hasRelease := releaseWorkflow(t)
	if hasRelease {
		files[".github/workflows/release.yml"] = release
	}
	for name, body := range files {
		for _, bad := range []string{"devlicence", "GOFLAGS", "-tags"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q: a release build site must not carry the development tag", name, bad)
			}
		}
	}
	for _, name := range []string{".github/workflows/release.yml", "ci/supply-chain/test_supply_chain.sh"} {
		if strings.Contains(files[name], "deploy/local/") {
			t.Errorf("%s points at deploy/local/: a release path must not build a local (tagged) Dockerfile", name)
		}
	}
	for _, name := range []string{"Dockerfile", "deploy/images/tool-gw.Dockerfile", "deploy/images/worker-temporal.Dockerfile"} {
		n := 0
		for _, line := range strings.Split(files[name], "\n") {
			if strings.HasPrefix(line, "RUN CGO_ENABLED=0 go build ") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s has %d release build lines, want exactly 1", name, n)
		}
	}
	if hasRelease && !strings.Contains(files[".github/workflows/release.yml"], "release_image Dockerfile . control-api") {
		t.Error("release.yml no longer builds control-api from the root Dockerfile")
	}
	const control = `["control-api", "Dockerfile", ".", "./cmd/control-api"]`
	if got := strings.Count(files["ci/supply-chain/test_supply_chain.sh"], control); got != 1 {
		t.Errorf("test_supply_chain.sh names the root Dockerfile for control-api %d times, want 1", got)
	}
}

// releaseWorkflow reads .github/workflows/release.yml, or reports false when the tree has none (a public export).
func releaseWorkflow(t *testing.T) (string, bool) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml")); errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	return string(readRepoFile(t, ".github/workflows/release.yml")), true
}

// TestReleaseWorkflowIsReadWhereverItExists: the release workflow is skipped only in a tree without it.
func TestReleaseWorkflowIsReadWhereverItExists(t *testing.T) {
	_, err := os.Stat(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	body, ok := releaseWorkflow(t)
	if ok != (err == nil) || ok != (body != "") {
		t.Fatalf("release.yml present=%v, read=%v with %d bytes", err == nil, ok, len(body))
	}
}

// TestLocalComposeBuildKeepsDevLicenceTag: the local control-api image is a development build, so the demo's
// development licence keeps every feature on.
func TestLocalComposeBuildKeepsDevLicenceTag(t *testing.T) {
	const want = "RUN CGO_ENABLED=0 go build -tags devlicence -trimpath -ldflags='-s -w' -o /control-api ./cmd/control-api"
	var lines []string
	for _, line := range strings.Split(string(readRepoFile(t, "deploy/local/Dockerfile.control-api")), "\n") {
		if strings.Contains(line, "go build") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || lines[0] != want {
		t.Errorf("deploy/local/Dockerfile.control-api build lines = %q, want exactly %q", lines, want)
	}
	const service = "\n  control-api:\n    build:\n      context: ../..\n      dockerfile: deploy/local/Dockerfile.control-api\n"
	if !strings.Contains(string(readRepoFile(t, "deploy/local/docker-compose.yml")), service) {
		t.Error("the compose control-api service no longer builds deploy/local/Dockerfile.control-api")
	}
}

// TestDevKeyBuildConstraintsArePinned: the build constraint of each constant file is exactly the tag and nothing
// else (a cgo or GOOS term would make a release build, with CGO_ENABLED=0, a development build), and each file holds
// the one constant of its state.
func TestDevKeyBuildConstraintsArePinned(t *testing.T) {
	for _, c := range []struct{ constraint, constant, body string }{
		{"//go:build devlicence", "const DevLicenceBuild = true", string(readRepoFile(t, "internal/shared/edition/devkey_on.go"))},
		{"//go:build !devlicence", "const DevLicenceBuild = false", string(readRepoFile(t, "internal/shared/edition/devkey_off.go"))},
	} {
		lines := strings.Split(c.body, "\n")
		if lines[0] != c.constraint {
			t.Errorf("first line %q, want exactly %q", lines[0], c.constraint)
		}
		n := 0
		for _, line := range lines {
			if line == c.constant {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q occurs %d times in the file with constraint %q, want 1", c.constant, n, c.constraint)
		}
		if strings.Count(c.body, "DevLicenceBuild =") != 1 {
			t.Errorf("file with constraint %q declares DevLicenceBuild more than once", c.constraint)
		}
	}
}
