package main

// the model a Policy Studio draft from a document is written with
// (POST /v1/policy/drafts/from-document).
//
//	CONTROL_API_POLICY_DRAFT_MODEL   a model name of the model gateway: one of the models of
//	                                 CONTROL_API_MODEL_GATEWAY_FILE, or mock-echo with
//	                                 CONTROL_API_MODEL_GATEWAY_MOCK=enabled (local only).
//	                                 Unset: every draft from a document is written by the
//	                                 studio's rule-template matcher, and its record says so.
//
// The call goes through the in-process model gateway (d.gateway) like every other completion
// of this process: the prompt is stored under the caller's tenant prefix in the object store,
// and the gateway resolves the provider key, debits the tenant's budget and writes its own
// agp.model.complete audit row. A name that the gateway does not serve is a start error, and so
// is a configured name when the gateway or the object store (where the prompt is stored) was not
// composed: a configured model is never silently replaced by the template matcher.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// policyDraftPromptPrefix is where drafting prompts are stored, relative to the tenant prefix.
const policyDraftPromptPrefix = "policy-drafts/prompts/"

var errPolicyDraftModel = errors.New("policy draft model unavailable")

// loadPolicyDraftModelConfig reads CONTROL_API_POLICY_DRAFT_MODEL against the model gateway
// configuration (c.completion must already be loaded).
func loadPolicyDraftModelConfig(c *config, getenv func(string) string) error {
	name := getenv("CONTROL_API_POLICY_DRAFT_MODEL")
	if name == "" {
		return nil
	}
	if !gatewayServes(c, name) {
		return errors.New("CONTROL_API_POLICY_DRAFT_MODEL must name a model of CONTROL_API_MODEL_GATEWAY_FILE (or mock-echo with CONTROL_API_MODEL_GATEWAY_MOCK=enabled)")
	}
	c.policyDraftModel = name
	return nil
}

// policyDraftModel is the studio's drafting model, or nil (the template matcher) when none is
// configured. A configured model without the composed gateway or object store is a start error.
func (d *deps) policyDraftModel() (policystudio.DraftModel, error) {
	switch {
	case d.cfg.policyDraftModel == "":
		return nil, nil
	case d.gateway == nil:
		return nil, errors.New("CONTROL_API_POLICY_DRAFT_MODEL is set but the model gateway is not composed")
	case d.objects == nil:
		return nil, errors.New("CONTROL_API_POLICY_DRAFT_MODEL is set but no object store is configured (OBJECT_STORE_ENDPOINT, OBJECT_STORE_BUCKET, " +
			"OBJECT_STORE_ACCESS_KEY_FILE, OBJECT_STORE_SECRET_KEY_FILE): the drafting prompts are stored there")
	}
	return gatewayDraftModel{gateway: d.gateway, prompts: d.objects, model: d.cfg.policyDraftModel}, nil
}

// gatewayDraftModel adapts the model gateway to policystudio.DraftModel.
type gatewayDraftModel struct {
	gateway modelgw.ModelGateway
	prompts object.ObjectStore
	model   string
}

var _ policystudio.DraftModel = gatewayDraftModel{}

// Draft stores the prompt content-addressed under the caller's tenant and asks the gateway.
// Every failure is errPolicyDraftModel alone: no upstream or store text leaves here.
func (m gatewayDraftModel) Draft(ctx context.Context, prompt []byte, idempotencyKey string) (string, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return "", "", errPolicyDraftModel
	}
	sum := sha256.Sum256(prompt)
	digest := hex.EncodeToString(sum[:])
	ref := policyDraftPromptPrefix + digest + ".txt"
	if err := m.prompts.Put(object.ObjectRef{TenantID: scope.TenantID, Key: ref, SHA256: digest, Size: int64(len(prompt)),
		Classification: "internal", Encryption: "AES256"}, prompt); err != nil {
		return "", "", errPolicyDraftModel
	}
	resp, err := m.gateway.Complete(ctx, modelgw.ModelRequest{TenantID: scope.TenantID, Purpose: policystudio.DraftPurpose,
		Classification: []string{"internal"}, Model: m.model, PromptRef: ref, IdempotencyKey: idempotencyKey})
	if err != nil || resp.Model != m.model {
		return "", "", errPolicyDraftModel
	}
	return resp.Model, resp.Output, nil
}
