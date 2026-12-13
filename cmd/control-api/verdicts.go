package main

// (signed verdicts and replay of a past decision). The Tool Gateway signs every decision row
// with the dedicated Ed25519 verdict key; control-api holds the same key and serves its public
// half, the verification of a row and the replay of its stored policy input
// (internal/modules/governance/verdicts):
//
//	CONTROL_API_VERDICT_SIGNING_KEY_FILE  the verdict key: an Ed25519 seed, 64 lowercase hex
//	                                      digits (one trailing newline allowed) or 32 raw bytes;
//	                                      the same file as tool-gw's TOOLGW_VERDICT_SIGNING_KEY_FILE.
//	                                      An unreadable or malformed file is a boot error. (The
//	                                      comparisons against the qualification attestation
//	                                      seed and keyring left with the data plane: those settings
//	                                      refuse start,.)
//	                                      Unset is a boot error unless CONTROL_API_ENVIRONMENT is
//	                                      local (unset is local): there the public key answers 503
//	                                      verdict_signing_unavailable and a signed row verifies as
//	                                      verdict_key_unavailable. ci is not exempt: the kind setups
//	                                      create a throwaway key.
//	CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE
//	                                      the verdict public keyring (rotation), beside the seed:
//	                                      {"keys":[{key_id, public_key, status: active|retired,
//	                                      not_after?}]} (decisionlog.ParseVerdictKeyring). Required
//	                                      whenever the key is set, and refused without it; the key
//	                                      must be an active, unexpired key of the keyring at boot.
//	                                      A row's key_id resolves against it, so a row signed by a
//	                                      retired key still verifies (retired_key); the public-key
//	                                      route serves it, the current key first. A key with
//	                                      tenant_id is a hybrid data plane's own key: it
//	                                      verifies that tenant's rows only (key_tenant_mismatch
//	                                      otherwise), is listed to that tenant only, and can never
//	                                      be control-api's own signing key.
//	CONTROL_API_VERDICT_V1_NOT_AFTER     optional, RFC 3339: closes the v1 compatibility
//	                                      window. Every row is signed as a v2 verdict, which also
//	                                      signs its stage; a row signed before v2 verifies as v1
//	                                      (stage not signed, verdict_version 1) while the window is
//	                                      open (unset), and as verdict_v1_retired (not valid) when
//	                                      decided after this time. Set it once every signer writes
//	                                      v2. Requires the keyring; a malformed value refuses boot.
//
// Replay evaluates through the Policy Studio's evaluator (policystudio.Service.EvaluateStored)
// with the policy public key (CONTROL_API_POLICY_PUBLIC_KEY_FILE): a published version is
// replayed only when its signature verifies.

import (
	"errors"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/modules/governance/verdicts"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

const (
	envVerdictKeyFile     = "CONTROL_API_VERDICT_SIGNING_KEY_FILE"
	envVerdictKeyringFile = "CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE"
	envVerdictV1NotAfter  = "CONTROL_API_VERDICT_V1_NOT_AFTER"
)

// loadVerdictConfig reads the verdict key into c.verdictKey and its keyring into
// c.verdictKeyring. No message carries file content.
func loadVerdictConfig(c *config, getenv func(string) string) error {
	path, ringPath := getenv(envVerdictKeyFile), getenv(envVerdictKeyringFile)
	var v1NotAfter time.Time
	if raw := getenv(envVerdictV1NotAfter); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return errors.New(envVerdictV1NotAfter + " must be an RFC 3339 time")
		}
		if ringPath == "" {
			return errors.New(envVerdictV1NotAfter + " is set without " + envVerdictKeyringFile + ": it bounds the verification of v1 verdicts against the keyring")
		}
		v1NotAfter = at
	}
	if path == "" {
		if c.environment != "local" {
			return errors.New(envVerdictKeyFile + " is required outside local: every recorded decision is signed with the verdict key")
		}
		if ringPath != "" {
			return errors.New(envVerdictKeyringFile + " is set without " + envVerdictKeyFile + ": set both or neither")
		}
		return nil
	}
	raw, err := readBounded(path)
	if err != nil {
		return errors.New(envVerdictKeyFile + " unreadable or larger than 64 KiB")
	}
	key, err := decisionlog.ParseVerdictSeed(raw)
	if err != nil {
		return errors.New(envVerdictKeyFile + " must hold an Ed25519 seed: 64 lowercase hex digits or 32 raw bytes")
	}
	if ringPath == "" {
		return errors.New(envVerdictKeyringFile + " is required with " + envVerdictKeyFile + ": rows resolve their key_id against the verdict public keyring")
	}
	raw, err = readBounded(ringPath)
	if err != nil {
		return errors.New(envVerdictKeyringFile + " unreadable or larger than 64 KiB")
	}
	ring, err := decisionlog.ParseVerdictKeyring(raw)
	if err != nil {
		return errors.New(envVerdictKeyringFile + ` must be a verdict public keyring: {"keys":[{key_id, public_key, status: active|retired, not_after?}]}, at least one active`)
	}
	if err = ring.RequireActive(key, time.Now()); err != nil {
		return errors.New(envVerdictKeyFile + " is not an active key of " + envVerdictKeyringFile + ": add its public key as active (retire the previous key) before signing with it")
	}
	// control-api signs for every tenant (compliance reports), so its key is
	// platform-wide; a data plane's key (tenant_id in the keyring) is only ever verified here.
	if err = ring.RequireScope(key, ""); err != nil {
		return errors.New(envVerdictKeyFile + " is a data plane's key (tenant_id in " + envVerdictKeyringFile + "): control-api signs with the platform-wide key only")
	}
	if !v1NotAfter.IsZero() {
		ring.SetV1NotAfter(v1NotAfter)
	}
	c.verdictKey, c.verdictKeyring = key, ring
	return nil
}

// verdictsHandler builds the routes over d.db, with the studio's evaluator.
func (d *deps) verdictsHandler() http.Handler {
	studioOpts := []policystudio.Option{policystudio.WithPack(d.packOn(policystudio.Pack)), policystudio.WithSandbox(policy.TemplateSandbox{})}
	if d.cfg.policyVerifier != nil {
		studioOpts = append(studioOpts, policystudio.WithVerifier(d.cfg.policyVerifier))
	}
	opts := []verdicts.Option{verdicts.WithPack(d.packOn(verdicts.Pack)), verdicts.WithEvaluator(policystudio.NewService(d.db, studioOpts...))}
	if d.cfg.verdictKey != nil {
		opts = append(opts, verdicts.WithKey(d.cfg.verdictKey))
	}
	if d.cfg.verdictKeyring != nil {
		opts = append(opts, verdicts.WithKeyring(d.cfg.verdictKeyring))
	}
	return verdicts.NewHandler(verdicts.NewService(d.db, opts...))
}
