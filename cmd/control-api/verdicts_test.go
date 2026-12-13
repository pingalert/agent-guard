package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// testVerdictKeyFile is a verdict key every test of this package may name (envMap supplies it,
// with testVerdictKeyringFile, its one-key keyring); TestMain writes both to a temporary
// directory and removes them after the run.
var testVerdictKeyFile, testVerdictKeyringFile string

// verdictKeyringJSON is a verdict public keyring of the given seeds (64 hex each): the first
// active, the rest retired.
func verdictKeyringJSON(seeds ...string) []byte {
	keys := []map[string]string{}
	for i, seed := range seeds {
		signer, err := decisionlog.ParseVerdictSeed([]byte(seed))
		if err != nil {
			panic(err)
		}
		status := decisionlog.VerdictKeyRetired
		if i == 0 {
			status = decisionlog.VerdictKeyActive
		}
		keys = append(keys, map[string]string{"key_id": signer.KeyID(), "public_key": hex.EncodeToString(signer.PublicKey()), "status": status})
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		panic(err)
	}
	return raw
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "control-api-verdict-")
	if err != nil {
		panic(err)
	}
	installTestEdition(dir) // every feature on for the existing tests
	testVerdictKeyFile = filepath.Join(dir, "verdict-seed")
	seed := sha256.Sum256([]byte("control-api test verdict key"))
	if err = os.WriteFile(testVerdictKeyFile, []byte(hex.EncodeToString(seed[:])), 0o600); err != nil {
		panic(err)
	}
	testVerdictKeyringFile = filepath.Join(dir, "verdict-keyring.json")
	if err = os.WriteFile(testVerdictKeyringFile, verdictKeyringJSON(hex.EncodeToString(seed[:])), 0o600); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// TestVerdictKeyConfig: the verdict key file is a boot requirement outside local (ci
// included); a malformed key is refused everywhere.
func TestVerdictKeyConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	seedA, seedB := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	keyA, keyB := write("a", seedA+"\n"), write("b", seedB)
	ringA, ringB := write("ring-a", string(verdictKeyringJSON(seedA))), write("ring-b", string(verdictKeyringJSON(seedB)))
	if _, err := loadConfig(envMap(map[string]string{envVerdictKeyFile: keyB, envVerdictKeyringFile: ringB})); err != nil {
		t.Fatalf("a key of its own refused: %v", err)
	}
	for _, env := range []string{"ci", "staging", "prod-saas", "prod", "dedicated", "hybrid-control", "hybrid-dp"} {
		_, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, envVerdictKeyFile: ""}))
		if err == nil || !strings.Contains(err.Error(), envVerdictKeyFile+" is required outside local") {
			t.Fatalf("%s without a verdict key: err = %v", env, err)
		}
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, envVerdictKeyFile: keyA, envVerdictKeyringFile: ringA}))
		if err != nil || c.verdictKey == nil || c.verdictKeyring == nil {
			t.Fatalf("%s with a verdict key: err = %v", env, err)
		}
	}
	for _, env := range []string{"", "local"} {
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, envVerdictKeyFile: ""}))
		if err != nil || c.verdictKey != nil {
			t.Fatalf("%q without a verdict key: key %v err %v", env, c.verdictKey, err)
		}
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "none"), "short": write("short", "abcd"), "upper": write("upper", strings.ToUpper(seedA))} {
		if _, err := loadConfig(envMap(map[string]string{envVerdictKeyFile: path, envVerdictKeyringFile: ringA})); err == nil {
			t.Fatalf("%s verdict key accepted", name)
		}
	}
	// The attestation seed and keyring comparisons left with the data plane: their
	// settings refuse start (TestConfigRefusesDataPlaneVariables).
	_, err := loadConfig(envMap(map[string]string{envVerdictKeyFile: keyA, envVerdictKeyringFile: ringA, "CONTROL_API_QUALIFICATION_ATTESTATION_SEED_FILE": write("att", seedA)}))
	if err == nil || !strings.Contains(err.Error(), "CONTROL_API_QUALIFICATION_ATTESTATION_SEED_FILE") {
		t.Fatalf("attestation seed with a verdict key: err = %v", err)
	}
}

// TestVerdictKeyringConfig (rotation): the verdict public keyring is required with the key and
// refused without it; boot refuses unless the signing key is an active, unexpired key of the
// keyring; after a rotation (new key active, old retired) the new key boots and the old one does
// not. No message carries key bytes.
func TestVerdictKeyringConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	seedOld, seedNew := strings.Repeat("1d", 32), strings.Repeat("2e", 32)
	keyOld, keyNew := write("old", seedOld), write("new", seedNew)
	rotated := write("rotated", string(verdictKeyringJSON(seedNew, seedOld)))
	signerOld, err := decisionlog.ParseVerdictSeed([]byte(seedOld))
	if err != nil {
		t.Fatal(err)
	}
	expired := write("expired", `{"keys":[{"key_id":"`+signerOld.KeyID()+`","public_key":"`+hex.EncodeToString(signerOld.PublicKey())+`","status":"active","not_after":"2020-01-01T00:00:00Z"}]}`)
	// a data plane's key (tenant_id) verifies here but is never control-api's own key.
	planeKey := write("plane", `{"keys":[{"key_id":"`+signerOld.KeyID()+`","public_key":"`+hex.EncodeToString(signerOld.PublicKey())+`","status":"active","tenant_id":"01999999-0000-7000-8000-0000000000a1"}]}`)
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"key without keyring":       {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: ""}, envVerdictKeyringFile + " is required with " + envVerdictKeyFile},
		"keyring without key":       {map[string]string{"CONTROL_API_ENVIRONMENT": "local", envVerdictKeyFile: "", envVerdictKeyringFile: rotated}, "set both or neither"},
		"active key missing":        {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: write("only-old", string(verdictKeyringJSON(seedOld)))}, "is not an active key of"},
		"retired signing key":       {map[string]string{envVerdictKeyFile: keyOld, envVerdictKeyringFile: rotated}, "is not an active key of"},
		"expired signing key":       {map[string]string{envVerdictKeyFile: keyOld, envVerdictKeyringFile: expired}, "is not an active key of"},
		"malformed keyring":         {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: write("bad", `{"keys":[]}`)}, "must be a verdict public keyring"},
		"unreadable keyring":        {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: filepath.Join(dir, "absent")}, envVerdictKeyringFile + " unreadable"},
		"seed as keyring file":      {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: keyNew}, "must be a verdict public keyring"},
		"data plane key as own key": {map[string]string{envVerdictKeyFile: keyOld, envVerdictKeyringFile: planeKey}, "is a data plane's key"},
		// the v1 window end is an RFC 3339 time and needs the keyring.
		"malformed v1 window":   {map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: rotated, envVerdictV1NotAfter: "yesterday"}, envVerdictV1NotAfter + " must be an RFC 3339 time"},
		"v1 window, no keyring": {map[string]string{"CONTROL_API_ENVIRONMENT": "local", envVerdictKeyFile: "", envVerdictKeyringFile: "", envVerdictV1NotAfter: "2026-10-16T00:00:00Z"}, "is set without " + envVerdictKeyringFile},
	} {
		_, err := loadConfig(envMap(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if strings.Contains(err.Error(), seedNew) || strings.Contains(err.Error(), seedOld) {
			t.Fatalf("%s: the error carries key bytes", name)
		}
	}
	c, err := loadConfig(envMap(map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: rotated}))
	if err != nil || c.verdictKeyring == nil || len(c.verdictKeyring.Keys(c.verdictKey.KeyID())) != 2 || !c.verdictKeyring.V1NotAfter().IsZero() {
		t.Fatalf("rotated keyring: err = %v", err)
	}
	c, err = loadConfig(envMap(map[string]string{envVerdictKeyFile: keyNew, envVerdictKeyringFile: rotated, envVerdictV1NotAfter: "2026-10-16T00:00:00Z"}))
	if err != nil || !c.verdictKeyring.V1NotAfter().Equal(time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("v1 window: %v %v", err, c.verdictKeyring.V1NotAfter())
	}
}
