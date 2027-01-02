package eventsub

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 64 << 10

// Routes are the patterns NewHandler serves; cmd/control-api mounts them behind Pack.
var Routes = []string{"POST /v1/event-subscriptions", "GET /v1/event-subscriptions", "GET /v1/event-subscriptions/{id}",
	"DELETE /v1/event-subscriptions/{id}", "GET /v1/event-subscriptions/{id}/deliveries",
	"POST /v1/event-subscriptions/{id}/replay", "GET /v1/event-subscriptions/{id}/stream",
	"POST /v1/event-subscriptions/{id}/stream/resume"}

// NewHandler mounts the subscription API. With the pack off every path is an indistinguishable 404.
//
//	POST   /v1/event-subscriptions        create (entitlement.manage; Idempotency-Key)
//	GET    /v1/event-subscriptions        list the active ones (entitlement.manage or audit.read)
//	GET    /v1/event-subscriptions/{id}   read one, active or deleted
//	DELETE /v1/event-subscriptions/{id}   active -> deleted (entitlement.manage; Idempotency-Key)
//	GET    /v1/event-subscriptions/{id}/deliveries?after=&order=&state=   the delivery log (entitlement.manage or audit.read)
//	POST   /v1/event-subscriptions/{id}/replay?from_cursor=  queue settled deliveries again (entitlement.manage; Idempotency-Key)
//	GET    /v1/event-subscriptions/{id}/stream   an ocsf subscription's stream (entitlement.manage or audit.read)
//	POST   /v1/event-subscriptions/{id}/stream/resume?from_event=  resume or rewind it (entitlement.manage; Idempotency-Key)
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/event-subscriptions", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(r) {
			writeError(w, r, ErrInvalid)
			return
		}
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		sub, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, sub, err)
	})
	mux.HandleFunc("GET /v1/event-subscriptions", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(r) {
			writeError(w, r, ErrInvalid)
			return
		}
		subs, err := svc.List(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": subs}, err)
	})
	mux.HandleFunc("GET /v1/event-subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(r) {
			writeError(w, r, ErrInvalid)
			return
		}
		sub, err := svc.Get(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, sub, err)
	})
	mux.HandleFunc("DELETE /v1/event-subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(r) {
			writeError(w, r, ErrInvalid)
			return
		}
		if err := svc.Delete(r.Context(), pathID(r)); err != nil {
			writeError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/event-subscriptions/{id}/deliveries", func(w http.ResponseWriter, r *http.Request) {
		q, err := deliveryQuery(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		list, err := svc.Deliveries(r.Context(), pathID(r), q)
		respond(w, r, http.StatusOK, map[string]any{"items": list}, err)
	})
	mux.HandleFunc("POST /v1/event-subscriptions/{id}/replay", func(w http.ResponseWriter, r *http.Request) {
		from, ok := onlyQuery(r, "from_cursor")
		if !ok {
			writeError(w, r, ErrInvalid)
			return
		}
		result, err := svc.Replay(r.Context(), pathID(r), from)
		respond(w, r, http.StatusAccepted, result, err)
	})
	mux.HandleFunc("GET /v1/event-subscriptions/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(r) {
			writeError(w, r, ErrInvalid)
			return
		}
		status, err := svc.Stream(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, status, err)
	})
	mux.HandleFunc("POST /v1/event-subscriptions/{id}/stream/resume", func(w http.ResponseWriter, r *http.Request) {
		from, ok := onlyQuery(r, "from_event")
		if !ok {
			writeError(w, r, ErrInvalid)
			return
		}
		status, err := svc.ResumeStream(r.Context(), pathID(r), from)
		respond(w, r, http.StatusOK, status, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func noQuery(r *http.Request) bool {
	return len(r.URL.Query()) == 0
}

// onlyQuery returns the single value of name when the query holds nothing else ("" when absent); any other
// parameter, or name repeated, is refused.
func onlyQuery(r *http.Request, name string) (string, bool) {
	q := r.URL.Query()
	values, present := q[name]
	if len(q) > 1 || (len(q) == 1 && !present) || len(values) > 1 {
		return "", false
	}
	return q.Get(name), true
}

// deliveryQuery reads the delivery log's parameters, each at most once: order (asc, the default, or desc), state (one
// delivery state) and after, whose id the service checks (an empty after is the start of the log). Any other
// parameter or value, or a query string that does not parse, is ErrInvalid.
func deliveryQuery(r *http.Request) (DeliveryQuery, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return DeliveryQuery{}, ErrInvalid
	}
	var q DeliveryQuery
	for name, given := range values {
		if len(given) != 1 {
			return DeliveryQuery{}, ErrInvalid
		}
		value := given[0]
		switch {
		case name == "after":
			q.After = value
		case name == "order" && (value == "asc" || value == "desc"):
			q.NewestFirst = value == "desc"
		case name == "state" && (value == DeliveryPending || value == DeliveryDelivered || value == DeliveryDead):
			q.State = value
		default:
			return DeliveryQuery{}, ErrInvalid
		}
	}
	return q, nil
}

// pathID is the path id, or "" when it is not a canonical UUIDv7, which Get and Delete answer 404.
func pathID(r *http.Request) string {
	id, err := types.Parse[types.PrincipalID](r.PathValue("id"))
	if err != nil {
		return "" // malformed: the service answers 404 before the database
	}
	return string(id)
}

// decode is strict: one JSON object, no unknown fields, no trailing data, at most 64 KiB.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrLimit):
		return "subscription limit reached"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}. An endpoint refused by ValidEndpoint carries
// endpoint_not_allowed as the only detail; nothing else is ever detailed.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	if f, ok := edition.RequiredFeature(err); ok {
		edition.WriteRequired(w, requestID, f)
		return
	}
	details := []string{}
	if errors.Is(err, ErrEndpointNotAllowed) {
		details = []string{"endpoint_not_allowed"}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
