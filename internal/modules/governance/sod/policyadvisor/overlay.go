package policyadvisor

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Overlay properties of the tool-access template the two overlay kinds are written into
// (policies/templates/tool-access/overlay.schema.json).
const (
	propPreApprovals = "pre_approvals"
	propDenyAgent    = "deny_agent_capabilities"
	propDenyAll      = "deny_capabilities"
)

// amendOverlay returns overlay with the proposal's change in it. It adds nothing that is
// already there: a pre-approval of the same agent and capability is updated to the proposed
// cap, and a deny that is already listed is left as it is, so converting a proposal that is
// already in the draft changes nothing. Everything else in the overlay is carried over
// untouched; the draft store validates and canonicalises the result.
func amendOverlay(templateID string, overlay json.RawMessage, p row) (json.RawMessage, error) {
	if templateID != OverlayTemplate {
		return nil, reasonErr(ErrPrecondition, ReasonTemplate)
	}
	dec := json.NewDecoder(bytes.NewReader(overlay))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, reasonErr(ErrPrecondition, ReasonOverlayInvalid)
	}
	list := func(property string) ([]any, error) {
		value, present := doc[property]
		if !present {
			return nil, nil
		}
		items, ok := value.([]any)
		if !ok {
			return nil, reasonErr(ErrPrecondition, ReasonOverlayInvalid, "/"+property)
		}
		return items, nil
	}
	// pair finds the item of a keyed list with this agent and capability.
	pair := func(items []any, agentID string) map[string]any {
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if ok && entry["agent_id"] == agentID && entry["capability"] == p.Capability {
				return entry
			}
		}
		return nil
	}
	switch {
	case p.ActionKind == ActionCappedPreApproval:
		items, err := list(propPreApprovals)
		if err != nil {
			return nil, err
		}
		limit := json.Number(strconv.Itoa(int(p.MaxPerDay.Int64)))
		if entry := pair(items, p.AgentID.String); entry != nil {
			entry["max_per_day"] = limit
		} else {
			doc[propPreApprovals] = append(items, map[string]any{"agent_id": p.AgentID.String, "capability": p.Capability, "max_per_day": limit})
		}
	case p.ActionKind == ActionOverlayDeny && p.AgentID.Valid:
		items, err := list(propDenyAgent)
		if err != nil {
			return nil, err
		}
		if pair(items, p.AgentID.String) == nil {
			doc[propDenyAgent] = append(items, map[string]any{"agent_id": p.AgentID.String, "capability": p.Capability})
		}
	case p.ActionKind == ActionOverlayDeny:
		items, err := list(propDenyAll)
		if err != nil {
			return nil, err
		}
		listed := false
		for _, item := range items {
			listed = listed || item == p.Capability
		}
		if !listed {
			doc[propDenyAll] = append(items, p.Capability)
		}
	default:
		return nil, reasonErr(ErrConflict, ReasonNotConvertible)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}
