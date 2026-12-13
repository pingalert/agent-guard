package testkit

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// localComposeVars are the variables deploy/local/docker-compose.yml requires (`${NAME:?...}`)
// before Compose will interpolate the file at all, whichever profile a test starts.
// scripts/local_compose.py supplies them for its own actions (the demo ids, or the all-zero
// placeholder UUID for actions that start no agent); a test that calls `docker compose`
// directly does not get them.
var localComposeVars = []string{
	"LOCAL_DEMO_TENANT_ID",
	"LOCAL_DEMO_AGENT_ID",
	"LOCAL_DEMO_AGENT_VERSION_IDS",
	"LOCAL_DEMO_AGENT_GRANTOR_ID",
	"LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS",
}

// RequireLocalCompose skips the test unless a container daemon answers and every
// LOCAL_DEMO_* variable the local Compose file requires is set. The skip names what is missing.
//
// The one command that sets them (none of the services these tests start reads their values, so
// the placeholder UUID that local_compose.py itself uses for such actions is enough):
//
//	export LOCAL_DEMO_TENANT_ID=00000000-0000-7000-8000-000000000000 \
//	  LOCAL_DEMO_AGENT_ID=00000000-0000-7000-8000-000000000000 \
//	  LOCAL_DEMO_AGENT_VERSION_IDS=00000000-0000-7000-8000-000000000000 \
//	  LOCAL_DEMO_AGENT_GRANTOR_ID=00000000-0000-7000-8000-000000000000 \
//	  LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS=600
func RequireLocalCompose(t testing.TB) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("local compose: docker is not on PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		t.Skipf("local compose: the docker daemon is not reachable: %v", err)
	}
	var missing []string
	for _, name := range localComposeVars {
		if os.Getenv(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Skip("local compose: " + strings.Join(missing, ", ") + " not set (see testkit.RequireLocalCompose)")
	}
}
