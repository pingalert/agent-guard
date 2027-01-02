package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultWindow is the other end of a window given by one end only.
	DefaultWindow = 24 * time.Hour
	// MaxWindow is the widest window one read may ask for.
	MaxWindow = 31 * 24 * time.Hour
)

var (
	filterAction   = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,127}$`)
	filterOutcome  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	filterResource = regexp.MustCompile(`^[a-z][a-z0-9_.:/-]{0,127}$`)
	filterUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// FilterError names the one query parameter that was repeated or malformed.
type FilterError struct{ Field string }

func (e *FilterError) Error() string { return "invalid audit filter: field:" + e.Field }

// Filter narrows a read of the tenant audit trail. Every field is matched exactly, except
// Action with ActionPrefix, which matches every action that starts with Action (Action then
// ends with "."). A zero From means no time bound.
type Filter struct {
	From, To                                       time.Time
	Action                                         string
	ActionPrefix                                   bool
	Outcome, Resource, ActorPrincipalID, RequestID string
}

// filterParams is the order in which parameters are checked; the first bad one is reported.
var filterParams = []string{"from", "to", "action", "outcome", "resource", "actor_principal_id", "request_id"}

// ParseFilter reads the audit trail filters from q. Unknown parameters are ignored. A
// repeated or malformed filter parameter, or a window that is reversed, empty or wider than
// MaxWindow, is a *FilterError naming the parameter (window errors name "from").
func ParseFilter(q url.Values, now time.Time) (Filter, error) {
	for _, name := range filterParams {
		if len(q[name]) > 1 {
			return Filter{}, &FilterError{name}
		}
	}
	var f Filter
	value := func(name string) (string, bool) {
		given, ok := q[name]
		if !ok {
			return "", false
		}
		return given[0], true
	}
	instant := func(name string) (time.Time, bool, error) {
		raw, ok := value(name)
		if !ok {
			return time.Time{}, false, nil
		}
		at, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil || at.IsZero() {
			return time.Time{}, true, &FilterError{name}
		}
		return at.UTC(), true, nil
	}
	from, hasFrom, err := instant("from")
	if err != nil {
		return Filter{}, err
	}
	to, hasTo, err := instant("to")
	if err != nil {
		return Filter{}, err
	}
	now = now.UTC()
	if hasFrom || hasTo {
		switch {
		case hasFrom && !hasTo:
			to = from.Add(DefaultWindow)
		case hasTo && !hasFrom:
			if to.After(now) {
				to = now
			}
			from = to.Add(-DefaultWindow)
		}
		if to.After(now) {
			to = now
		}
		if from.IsZero() || !from.Before(to) || to.Sub(from) > MaxWindow {
			return Filter{}, &FilterError{"from"}
		}
		f.From, f.To = from, to
	}
	if raw, ok := value("action"); ok {
		if !filterAction.MatchString(raw) {
			return Filter{}, &FilterError{"action"}
		}
		f.Action, f.ActionPrefix = raw, strings.HasSuffix(raw, ".")
	}
	for _, field := range []struct {
		name   string
		re     *regexp.Regexp
		target *string
	}{{"outcome", filterOutcome, &f.Outcome}, {"resource", filterResource, &f.Resource}} {
		if raw, ok := value(field.name); ok {
			if !field.re.MatchString(raw) {
				return Filter{}, &FilterError{field.name}
			}
			*field.target = raw
		}
	}
	if raw, ok := value("actor_principal_id"); ok {
		lower := strings.ToLower(raw)
		if !filterUUID.MatchString(lower) {
			return Filter{}, &FilterError{"actor_principal_id"}
		}
		f.ActorPrincipalID = lower
	}
	if raw, ok := value("request_id"); ok {
		if !printable(raw) || credential.MatchString(raw) {
			return Filter{}, &FilterError{"request_id"}
		}
		f.RequestID = raw
	}
	return f, nil
}

func printable(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 256 {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Names lists the filters in use, sorted and comma-separated ("none" when there are none).
// A time window counts as both from and to. It never carries a value.
func (f Filter) Names() string {
	var names []string
	if !f.From.IsZero() {
		names = append(names, "from", "to")
	}
	for _, field := range []struct{ name, value string }{
		{"action", f.Action}, {"outcome", f.Outcome}, {"resource", f.Resource},
		{"actor_principal_id", f.ActorPrincipalID}, {"request_id", f.RequestID},
	} {
		if field.value != "" {
			names = append(names, field.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// clause appends f's conditions to a query whose arguments so far are args. Every value is
// a bind parameter; the action prefix is matched with starts_with, never LIKE, so "_" and "%"
// in a prefix match only themselves.
func (f Filter) clause(tenantID string, args []any) (string, []any) {
	var b strings.Builder
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if !f.From.IsZero() {
		b.WriteString(" AND occurred_at >= " + arg(f.From) + " AND occurred_at <= " + arg(f.To))
	}
	if f.Action != "" {
		if f.ActionPrefix {
			b.WriteString(" AND starts_with(action, " + arg(f.Action) + ")")
		} else {
			b.WriteString(" AND action = " + arg(f.Action))
		}
	}
	if f.Outcome != "" {
		b.WriteString(" AND outcome = " + arg(f.Outcome))
	}
	if f.Resource != "" {
		b.WriteString(" AND resource = " + arg(f.Resource))
	}
	if f.ActorPrincipalID != "" {
		digests := ActorDigests(tenantID, f.ActorPrincipalID)
		b.WriteString(" AND actor IN (" + arg(digests[0]) + ", " + arg(digests[1]) + ", " + arg(digests[2]) + ")")
	}
	if f.RequestID != "" {
		b.WriteString(" AND request_id = " + arg(f.RequestID))
	}
	return b.String(), args
}

// ActorDigests returns the three audit actors a person's rows carry in a tenant: the framing
// most writers use (ent-harness/actor/v1), the audit-read framing of this package and the
// archive, and the bare principal digest of the control API's SCIM session refusal. All are
// pseudonymous: none holds the principal id. The bare digest has no tenant in it; the read
// that uses it stays bound to the caller's tenant (tenant_id and row-level security).
func ActorDigests(tenantID, principalID string) []string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + principalID))
	bare := sha256.Sum256([]byte(principalID))
	return []string{"principal:" + hex.EncodeToString(sum[:]), auditReadActor(tenantID, principalID), "principal:" + hex.EncodeToString(bare[:])}
}

func auditReadActor(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/audit-actor/v1\x00" + tenantID + "\x00" + principalID))
	return "principal:" + hex.EncodeToString(sum[:])
}

// errorDetails returns the public details of a filter error.
func errorDetails(err error) []string {
	var fe *FilterError
	if errors.As(err, &fe) {
		return []string{"field:" + fe.Field}
	}
	return nil
}
