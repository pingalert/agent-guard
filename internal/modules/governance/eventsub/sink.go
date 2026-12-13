package eventsub

// the vendor SIEM sinks of the audit stream. A subscription with format sentinel
// or secops is an audit stream like ocsf: the same cursor, lease, retry, halt and resume, the same
// endpoint check before every send. Only the attempt differs: instead of a signed OCSF body, the batch's
// records go through internal/adapters/siemsink, which maps them to the vendor's shape, takes an OAuth2
// token with the tenant's credential document (the subscription's secret reference, under
// tenants/<tenant>/event-subscriptions/, resolved only for the bound tenant) and posts them to the vendor's
// ingestion API at the subscription's endpoint origin. The token endpoint must be on the same operator
// allow-list. Nothing here logs or stores a token, a credential or a receiver's text.

import (
	"context"
	"errors"

	"github.com/pingalert/agent-guard/internal/adapters/siemsink"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const (
	FormatSentinel = siemsink.KindSentinel
	FormatSecOps   = siemsink.KindSecOps
)

// sinkFormat reports whether format is a vendor sink.
func sinkFormat(format string) bool {
	return format == FormatSentinel || format == FormatSecOps
}

// streamFormat reports whether format is an audit stream: OCSF records to a signed endpoint or a
// vendor sink.
func streamFormat(format string) bool {
	return format == FormatOCSF || sinkFormat(format)
}

// attemptSink sends one batch of records to the subscription's vendor sink and returns the outcome and how
// many records the batch held. The whole attempt (the token, the ingestion request and the one resend after
// a refused cached token) runs within one attempt deadline, so the lease's backoff still exceeds it.
func (d Deliverer) attemptSink(ctx context.Context, sub Subscription, records []archive.OCSFRecord) (outcome, int) {
	doc, err := d.Secrets.Get(ctx, sub.SecretRef)
	if err != nil || len(doc) == 0 {
		return outcome{retry: true, reason: ReasonSecretUnavailable}, 0
	}
	defer clear(doc)
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	client := *d.Client
	sender := siemsink.Sender{Client: &client, Permit: d.Egress.Permit, Now: d.now, Options: d.Sinks}
	n, status, err := sender.Send(ctx, sub.Format, sub.Endpoint, doc, records)
	return classifySink(status, err), n
}

// classifySink maps a sink's result to an outcome. A credential document the sink cannot use waits for the
// tenant to fix it (retried, as a missing secret); a refused endpoint or token host and a batch that does not
// encode are final; the token endpoint's status is judged as an ingestion status is (classify): a refused
// credential (400, 401, 403) halts, 408, 429 and 5xx retry, a redirect halts. Everything else is classify's.
func classifySink(status int, err error) outcome {
	switch {
	case errors.Is(err, siemsink.ErrCredentials):
		return outcome{retry: true, reason: ReasonSecretUnavailable}
	case errors.Is(err, siemsink.ErrRefused):
		return outcome{state: DeliveryDead, reason: ReasonEndpointRefused}
	case errors.Is(err, siemsink.ErrInvalid):
		return outcome{state: DeliveryDead, reason: ReasonInvalidEvent}
	case errors.Is(err, siemsink.ErrTokenStatus):
		return classify(status, nil)
	}
	return classify(status, err)
}
