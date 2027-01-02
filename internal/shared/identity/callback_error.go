package identity

import "log/slog"

// idpErrorCodes are the error codes an authorization callback may carry: RFC 6749 section 4.1.2.1
// and OpenID Connect Core 1.0 section 3.1.2.6.
var idpErrorCodes = map[string]bool{
	"invalid_request": true, "unauthorized_client": true, "access_denied": true,
	"unsupported_response_type": true, "invalid_scope": true, "server_error": true,
	"temporarily_unavailable": true, "interaction_required": true, "login_required": true,
	"account_selection_required": true, "consent_required": true, "invalid_request_uri": true,
	"invalid_request_object": true, "request_not_supported": true, "request_uri_not_supported": true,
	"registration_not_supported": true,
}

// idpErrorCode is raw when it is one of idpErrorCodes, else "other": the value comes from the
// request and is never logged as sent.
func idpErrorCode(raw string) string {
	if idpErrorCodes[raw] {
		return raw
	}
	return "other"
}

// logCallbackError records that the IdP answered a pending sign-in with an error, for example
// invalid_scope or consent_required. Only the code is logged: never error_description, state or
// the authorization code. The line is not gated: any visitor can start a sign-in at /auth/login and
// come back with an error, so there is one line per such visit. The volume is bounded only by the
// pending-state write and the in-flight request cap; no rate limit is added here.
func logCallbackError(raw string) {
	slog.Default().Warn("identity.oidc.callback_error", "code", idpErrorCode(raw))
}
