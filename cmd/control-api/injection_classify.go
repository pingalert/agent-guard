package main

// S3: the model path of the Tool Gateway's prompt-injection classifier.
//
//	CONTROL_API_INJECTION_MODEL   a model name of the model gateway (as CONTROL_API_POLICY_DRAFT_MODEL:
//	                              one of CONTROL_API_MODEL_GATEWAY_FILE's models, or mock-echo with
//	                              CONTROL_API_MODEL_GATEWAY_MOCK=enabled, local only). Unset: the
//	                              classify route answers 503 and tool-gw scores with its heuristic.
//
// tool-gw composes no model gateway: the provider keys, the tenant budget and the completion audit
// stay here. It calls POST /v1/governance/injection/classify (modelgw.NewInjectionHandler), which
// asks this process's gateway once per segment under the caller's tenant (at most four at a time,
// under one deadline): the tenant's budget is debited and every completion writes its
// agp.model.complete audit row (the request id, the segment's sha256, the score and the model;
// the text is never stored).
//
// Who may call it: a service identity whose allowlist role is injection-classifier
// (CONTROL_API_SERVICE_ALLOWLIST_FILE, normally tool-gw's SPIFFE ID with a group naming this
// route), over the mutual-TLS service listener (or the development JWT-SVID path in local/ci),
// with the tenant in X-Ent-Service-Tenant. In local mode the mock identity may call it too (the
// local demo has no SPIRE). Anyone else, a human session included, is 403: the route spends the
// tenant's model budget on the gateway's behalf only. A configured model without the composed
// gateway is a start error.

import (
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// injectionClassifierRole is the service role of the caller the classify route admits.
const injectionClassifierRole = "injection-classifier"

// gatewayServes reports whether the composed model gateway serves model name (c.completion must
// already be loaded).
func gatewayServes(c *config, name string) bool {
	if !gatewayModelName.MatchString(name) {
		return false
	}
	if c.completion.gateway != nil {
		if _, ok := c.completion.gateway.models[name]; ok {
			return true
		}
	}
	return name == mockModelName && c.completion.gatewayMock
}

// loadInjectionModelConfig reads CONTROL_API_INJECTION_MODEL against the model gateway
// configuration.
func loadInjectionModelConfig(c *config, getenv func(string) string) error {
	name := getenv("CONTROL_API_INJECTION_MODEL")
	if name == "" {
		return nil
	}
	if !gatewayServes(c, name) {
		return errors.New("CONTROL_API_INJECTION_MODEL must name a model of CONTROL_API_MODEL_GATEWAY_FILE (or mock-echo with CONTROL_API_MODEL_GATEWAY_MOCK=enabled)")
	}
	c.injectionModel = name
	return nil
}

// injectionClassify is the classify route's handler, or nil (503) when no model is configured.
func (d *deps) injectionClassify() (http.Handler, error) {
	switch {
	case d.cfg.injectionModel == "":
		return nil, nil
	case d.gateway == nil:
		return nil, errors.New("CONTROL_API_INJECTION_MODEL is set but the model gateway is not composed")
	}
	return injectionClassifierOnly(modelgw.NewInjectionHandler(d.gateway, d.cfg.injectionModel)), nil
}

// injectionClassifierOnly admits the injection-classifier service identity (and, in local mode
// only, the mock identity); everyone else is 403 before anything is spent.
func injectionClassifierOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := verifiedFrom(r.Context())
		if (v.Service == nil || v.Service.Role != injectionClassifierRole) && !v.Mock {
			writeError(w, r, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}
