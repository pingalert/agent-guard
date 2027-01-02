package hitl

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Who an approver is. A sign-in acts under an id of its own, while an agent's sponsor is usually stored under the
// id of the person's directory entry (principals, written by SCIM): one person, two ids that are never equal. So an
// approval records the directory entries of the person who gave it (hitl_approval_approvers), and every count of
// approvers compares the sponsors with those too: the co-approval, the decision, the view and the Tool Gateway's
// lookup. The record is written once, by the approval itself, from the verified session; it is never read from a
// request.

// How a sign-in was matched to the directory (hitl_approval_approvers.matched_by).
const (
	matchedExternalID = "external_id"
	matchedUserName   = "user_name"
	matchedNone       = "none"
)

// Which of the two a record belongs to (hitl_approval_approvers.step). One person may co-approve and later decide:
// each is recorded as it was found then, and both are read together.
const (
	stepCoApproval = "co_approval"
	stepApproval   = "approval"
)

// maxDirectoryEntries bounds the entries one sign-in may match (the CHECK on directory_ids). More than that is a
// login name many people share, which tells nobody apart: it counts as no match.
const maxDirectoryEntries = 16

// The reasons of the two 403 answers an approver can get (ErrorV1.details).
const (
	ReasonApproverIsSponsor = "approver_is_sponsor"
	ReasonApproverUnknown   = "approver_unknown"
)

const (
	approverIsSponsorMessage = "you sponsor this agent, so your approval of its call does not count; someone else must approve it"
	approverUnknownMessage   = "your sign-in matches nobody in the directory, so the platform cannot tell whether you sponsor this agent; " +
		"someone else must approve the call, or an administrator must add you to the directory; if your login name changed, sign out and in again"
)

var (
	errApproverIsSponsor = fmt.Errorf("%s: %w", ReasonApproverIsSponsor, ErrForbidden)
	errApproverUnknown   = fmt.Errorf("%s: %w", ReasonApproverUnknown, ErrForbidden)
)

// approverError is the message and the reason of the two errors above, or two empty strings.
func approverError(err error) (message, reason string) {
	switch {
	case errors.Is(err, errApproverIsSponsor):
		return approverIsSponsorMessage, ReasonApproverIsSponsor
	case errors.Is(err, errApproverUnknown):
		return approverUnknownMessage, ReasonApproverUnknown
	}
	return "", ""
}

// owners are the sponsors of the agent behind a request, as stored. listed says that at least one of them is a
// person of the tenant's directory. A request always has one: an agent and a run are never deleted and an agent
// always has a sponsor, so none means that a row could not be seen.
type owners struct {
	ids    []string
	listed bool
}

// identities are the directory entries of a request's approvers, by the lower-cased id each acted under. An approver
// without an entry, or without a record (an approval given before the record existed), has none.
type identities map[string][]string

func (m identities) of(id string) []string { return m[strings.ToLower(id)] }

// countedAs is the id under which an approver is counted. It is the requester's or the sponsor's own id when the
// approver is that person under any of their ids, so that qualifyingApprovers leaves them out. It is also a barred id
// when it cannot be told: no sponsor was found, or the approver has no directory entry while a sponsor is a person of
// the directory. Otherwise it is the approver's directory entry, or, without one, the id they acted under.
func countedAs(requester string, o owners, id string, entries []string) string {
	if id == "" {
		return ""
	}
	if len(o.ids) == 0 {
		return requester
	}
	for _, barred := range append([]string{requester}, o.ids...) {
		if strings.EqualFold(barred, id) || holds(entries, barred) {
			return barred
		}
	}
	if len(entries) > 0 {
		return entries[0]
	}
	if o.listed {
		return o.ids[0]
	}
	return id
}

func holds(entries []string, id string) bool {
	return slices.ContainsFunc(entries, func(entry string) bool { return strings.EqualFold(entry, id) })
}

// counted is countedAs for the approvers of one request. Two of them who share a directory entry are one person
// under two sign-ins and are counted under one id.
func counted(requester string, o owners, ids []string, who identities) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = countedAs(requester, o, id, who.of(id))
		if qualifyingApprovers(requester, o.ids, out[i:i+1]) == 0 {
			continue
		}
		for j, earlier := range ids[:i] {
			if slices.ContainsFunc(who.of(earlier), func(entry string) bool { return holds(who.of(id), entry) }) {
				out[i] = out[j]
				break
			}
		}
	}
	return out
}

// countedApprovers are the co-approvers and the decider ("" none yet) as they are counted.
func countedApprovers(requester string, o owners, co []string, decider string, who identities) ([]string, string) {
	all := counted(requester, o, append(slices.Clone(co), decider), who)
	return all[:len(co)], all[len(co)]
}

// admitApprover refuses an approver whose approval would never count: the requester (ErrForbidden), a sponsor of the
// agent under any of their ids, and a person who cannot be told from the sponsor.
func admitApprover(requester string, o owners, id string, entries []string) error {
	if len(o.ids) == 0 {
		return ErrUnavailable
	}
	as := countedAs(requester, o, id, entries)
	switch {
	case qualifyingApprovers(requester, o.ids, []string{as}) == 1:
		return nil
	case strings.EqualFold(requester, as):
		return ErrForbidden
	case len(entries) == 0 && qualifyingApprovers(requester, o.ids, []string{id}) == 1:
		return errApproverUnknown
	}
	return errApproverIsSponsor
}

// directoryMatch is what the directory says about one sign-in: its entries, the surest first, and how the first was
// matched (matchedNone without any).
type directoryMatch struct {
	entries []string
	by      string
}

// approverEntriesQuery finds the directory entries of the person who signed in: $1 the tenant, $2 the id they act
// under, $3 the provider's subject, $4 the login name of the session, $5 how many to read. The entry whose external id
// is the subject comes first; the subject may also be a login name (a SAML NameID often is). Login names are compared
// without case and outer white space, which SCIM stores as sent. An inactive entry counts: it may still be the sponsor.
const approverEntriesQuery = `SELECT p.id::text, CASE WHEN p.id = $2::uuid OR p.external_id = $3::text THEN 'external_id' ELSE 'user_name' END AS matched_by
	FROM principals p WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND (p.id = $2::uuid
		OR ($3::text <> '' AND (p.external_id = $3::text OR lower(btrim(p.user_name, E' \t\r\n')) = lower(btrim($3::text, E' \t\r\n'))))
		OR ($4::text <> '' AND lower(btrim(p.user_name, E' \t\r\n')) = lower(btrim($4::text, E' \t\r\n'))))
	ORDER BY matched_by, p.id LIMIT $5`

// approverEntries is the directory match of actor in tenantID.
func approverEntries(ctx context.Context, tx *sql.Tx, tenantID string, actor Actor) (directoryMatch, error) {
	found := directoryMatch{entries: []string{}, by: matchedNone}
	err := eachRow(ctx, tx, func(id, by, _ string) {
		if len(found.entries) == 0 {
			found.by = by
		}
		found.entries = append(found.entries, id)
	}, approverEntriesQuery, tenantID, actor.PrincipalID, actor.Subject, actor.UserName, maxDirectoryEntries+1)
	if len(found.entries) > maxDirectoryEntries {
		found = directoryMatch{entries: []string{}, by: matchedNone}
	}
	return found, err
}

// recordApprover writes who gave an approval, in its transaction and after the approval itself (the table's guard
// refuses a record without one).
func recordApprover(ctx context.Context, tx *sql.Tx, r row, approver, step string, found directoryMatch, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO hitl_approval_approvers (tenant_id, approval_id, approver_principal_id, step, directory_ids, matched_by, recorded_at)
		VALUES ($1, $2, $3, $4, $5::uuid[], $6, $7)`, r.TenantID, r.ID, approver, step, pq.Array(found.entries), found.by, at)
	return err
}

// approverIdentitiesQuery lists the recorded directory entries of the approvers of each request, in the order they
// were recorded: $1 the request ids, $2 their tenants.
const approverIdentitiesQuery = `SELECT q.id::text, a.approver_principal_id::text, e.id::text
	FROM unnest($1::uuid[], $2::uuid[]) AS q(id, tenant)
	JOIN hitl_approval_approvers a ON a.approval_id = q.id AND a.tenant_id = q.tenant
	CROSS JOIN LATERAL unnest(a.directory_ids) WITH ORDINALITY AS e(id, n)
	ORDER BY q.id, a.approver_principal_id, a.recorded_at, e.n`

// approverIdentities reads the recorded approvers of the requests, by request id.
func approverIdentities(ctx context.Context, tx *sql.Tx, ids, tenants []string) (map[string]identities, error) {
	out := map[string]identities{}
	err := eachRow(ctx, tx, func(id, approver, entry string) {
		if out[id] == nil {
			out[id] = identities{}
		}
		key := strings.ToLower(approver)
		out[id][key] = append(out[id][key], entry)
	}, approverIdentitiesQuery, pq.Array(ids), pq.Array(tenants))
	return out, err
}

// admit refuses an approver whose approval would not count (admitApprover). It judges what will be counted: the
// entries recorded when they co-approved, if they did, together with the ones their approval now records.
func (s *Service) admit(ctx context.Context, tx *sql.Tx, r row, actor Actor, found directoryMatch) error {
	owners, err := agentOwners(ctx, tx, r.TenantID, r.RequesterPrincipalID, r.AgentRunID)
	if err != nil || len(owners.ids) == 0 {
		return s.approverUnread(ctx, actor, "owners")
	}
	recorded, err := approverIdentities(ctx, tx, []string{r.ID}, []string{r.TenantID})
	if err != nil {
		return s.approverUnread(ctx, actor, "approvers")
	}
	entries := append(slices.Clone(recorded[r.ID].of(actor.PrincipalID)), found.entries...)
	return admitApprover(r.RequesterPrincipalID, owners, actor.PrincipalID, entries)
}

// admitDecision is admit for a decision. One approver decides an ordinary call, and that may be the sponsor: only
// when admit refuses does the consequence flag of the tool version matter. A version without a flag counts as
// high-consequence, as at the Tool Gateway; a flag that cannot be read decides nothing (ErrUnavailable).
func (s *Service) admitDecision(ctx context.Context, tx *sql.Tx, r row, actor Actor, found directoryMatch) error {
	refusal := s.admit(ctx, tx, r, actor, found)
	if refusal == nil || errors.Is(refusal, ErrUnavailable) {
		return refusal
	}
	if s.consequence == nil {
		// Without a source nothing is refused here: the approval is recorded and the Tool Gateway judges it.
		return nil
	}
	high, err := s.consequence(ctx, r.TenantID, r.Capability, r.ToolVersion)
	if err != nil {
		return s.approverUnread(ctx, actor, "consequence")
	}
	if !high {
		return nil
	}
	return s.refused(ctx, actor, refusal)
}

// refused logs a refusal about the sponsor with its reason and the request id of the answer, never with a person's
// id or name, and returns it.
func (s *Service) refused(ctx context.Context, actor Actor, err error) error {
	if _, reason := approverError(err); reason != "" {
		s.logger.WarnContext(ctx, "hitl.approver_refused", "reason", reason, "request_id", actor.RequestID)
	}
	return err
}

// approverUnread logs which step of an approval could not be read or written, and is ErrUnavailable.
func (s *Service) approverUnread(ctx context.Context, actor Actor, step string) error {
	s.logger.WarnContext(ctx, "hitl.approver_read_failed", "step", step, "request_id", actor.RequestID)
	return ErrUnavailable
}
