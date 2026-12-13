package webhook

import (
	"errors"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

// Webhook tools' approved output_schema (stores and approves it, enforces it). The gateway hands the
// executor the version's approved schema in toolgw.Call.OutputSchema (nil when none was approved), and the executor
// checks a delivered callback's response body against it with toolgw.ValidateOutput, the validator added for
// pinned MCP results, with the same refusal: a body that does not conform is withheld, the call fails with
// toolgw.ErrOutputSchemaMismatch (the gateway's failed row output_schema_mismatch, 503), and a schema ValidateOutput
// cannot use withholds the body as any executor failure (output_schema_unusable). Only when Config.CheckWebhookOutputSchema
// is on (off by default: the validator has no work budget of its own).

// checkWebhookOutput is res, an accepted attempt, when its body conforms to schema; otherwise a failed attempt that is
// never retried (the callback was delivered and its effect may have happened), with the fixed reason of the failure.
// The body is read as the gateway's sanitizer reads it (decoded into a value, the last of duplicated keys), so the
// output returned is the output checked.
func checkWebhookOutput(schema []byte, res attemptResult) attemptResult {
	switch err := toolgw.ValidateOutput(schema, res.output); {
	case err == nil:
		return res
	case errors.Is(err, toolgw.ErrOutputSchemaMismatch):
		return attemptResult{class: failPermanent, reason: "output_schema_mismatch", err: err}
	default:
		return attemptResult{class: failPermanent, reason: "output_schema_unusable", err: err} // not a schema the registry approves
	}
}
