package main

// the tool registry scores every pinned MCP definition with model classifier at pin
// time, as well as with its injection detector. The model is the injection classifier's (CONTROL_API_INJECTION_MODEL,
// injection_classify.go), asked through this process's model gateway in process (modelgw.ClassifyInjection): one
// completion per pin, under the maker's tenant, debited from its model budget and audited (agp.model.complete, the
// text's sha256, never the text). A tenant whose exec.modelgw pack is off is not asked. Unset, the registry scores
// with the detector only. The answer never refuses a pin: every pinned version is held for a change-approver.

import (
	"context"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
)

// definitionClassifier is the registry's model classifier of pinned definitions, or nil when no injection model is
// configured (or no gateway is composed, which injectionClassify already refuses at start).
func (d *deps) definitionClassifier() tool.DefinitionClassifier {
	if d.cfg.injectionModel == "" || d.gateway == nil {
		return nil
	}
	return gatewayDefinitionClassifier{gateway: d.gateway, model: d.cfg.injectionModel, entitled: d.packOn(modelgw.PackID)}
}

// gatewayDefinitionClassifier adapts the in-process model gateway to tool.DefinitionClassifier.
type gatewayDefinitionClassifier struct {
	gateway  modelgw.ModelGateway
	model    string
	entitled func(context.Context) bool
}

var _ tool.DefinitionClassifier = gatewayDefinitionClassifier{}

// ClassifyDefinition asks the model for text's score under the tenant bound to ctx. The classifier is named
// modelgw:<model>@<prompt version>, as tool-gw names it (toolgw.ClassifierClient).
func (c gatewayDefinitionClassifier) ClassifyDefinition(ctx context.Context, text string) (tool.ModelScore, error) {
	if c.entitled == nil || !c.entitled(ctx) {
		return tool.ModelScore{}, tool.ErrClassifierNotEntitled
	}
	answer, err := modelgw.ClassifyInjection(ctx, c.gateway, c.model, []string{text})
	if err != nil {
		return tool.ModelScore{}, err
	}
	if len(answer.Scores) != 1 || len(answer.Unusable) != 0 {
		return tool.ModelScore{}, tool.ErrClassifierUnusable
	}
	return tool.ModelScore{Classifier: "modelgw:" + answer.Model + "@" + answer.PromptVersion, Score: answer.Scores[0]}, nil
}
