package main

// the Policy Studio. control-api serves the studio's routes (pack
// agp.policy): templates, drafts, server test runs, proposals and the read side of published
// versions. It never signs: a version is signed where the maker-checker workflow executes an
// approved change, in worker-temporal (WORKER_POLICY_SIGNING_KEY_FILE).
//
// CONTROL_API_POLICY_PUBLIC_KEY_FILE is the public half of that key: one to eight PKIX
// "PUBLIC KEY" PEM blocks, each a P-256 key (the current key and any being rotated out),
// validated at boot. With it, proposing and rolling back are open and a version read reports
// whether its signature verifies. Unset, publishing is not configured for this installation:
// proposing and rolling back answer 503 policy_signing_unavailable (no change request is filed
// that could never be published) and everything else in the studio works.

import (
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// Compile-time pin: the studio's evaluator interface is the shared sandbox's method set (the
// studio does not import internal/shared/policy; it is composed here).
var _ policystudio.Sandbox = policy.TemplateSandbox{}

func loadPolicyStudioConfig(c *config, getenv func(string) string) error {
	path := getenv("CONTROL_API_POLICY_PUBLIC_KEY_FILE")
	if path == "" {
		return nil
	}
	// No message carries the file's bytes.
	raw, err := readBounded(path)
	if err != nil {
		return errors.New("CONTROL_API_POLICY_PUBLIC_KEY_FILE unreadable or larger than 64 KiB")
	}
	keys, err := policyversion.ParsePublicKeysPEM(raw)
	if err != nil {
		return errors.New("CONTROL_API_POLICY_PUBLIC_KEY_FILE must hold one to eight P-256 PUBLIC KEY PEM blocks and nothing else")
	}
	verifier, err := policyversion.NewVerifier(keys...)
	if err != nil {
		return errors.New("CONTROL_API_POLICY_PUBLIC_KEY_FILE must hold one to eight P-256 PUBLIC KEY PEM blocks and nothing else")
	}
	c.policyVerifier = verifier
	return nil
}

// policyStudio builds the studio handler over d.db. changes is the maker-checker service (nil
// without Temporal: proposing, rolling back and reopening are then 503). A configured drafting
// model that cannot be composed is an error (policyDraftModel).
func (d *deps) policyStudio(changes *sod.Service) (http.Handler, error) {
	opts := []policystudio.Option{policystudio.WithPack(d.packOn(policystudio.Pack)), policystudio.WithSandbox(policy.TemplateSandbox{})}
	if changes != nil {
		opts = append(opts, policystudio.WithChangeRequests(changes))
	}
	if d.cfg.policyVerifier != nil {
		opts = append(opts, policystudio.WithVerifier(d.cfg.policyVerifier))
	}
	if d.cfg.verdictKeyring != nil {
		// Only public keys: a run replay verifies recorded decisions against the keyring.
		opts = append(opts, policystudio.WithVerdictKeyring(d.cfg.verdictKeyring))
	} else if d.cfg.verdictKey != nil {
		opts = append(opts, policystudio.WithVerdictKey(d.cfg.verdictKey.KeyID(), d.cfg.verdictKey.PublicKey()))
	}
	model, err := d.policyDraftModel()
	if err != nil {
		return nil, err
	}
	if model != nil {
		opts = append(opts, policystudio.WithDraftModel(model))
	}
	return policystudio.NewHandler(policystudio.NewService(d.db, opts...)), nil
}
