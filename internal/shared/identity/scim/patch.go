package scim

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// A PATCH changes the attributes that access depends on (active, userName and externalId, called kept here) or is
// refused as a whole: every operation is read before anything is stored. A displayName is stored when it is a name, not
// a login. Any other attribute is left out and does not fail the request, because the provider's sync would stop on it
// and access does not depend on it. Whatever names one of the kept attributes and cannot be applied is refused, so a provider is never told that a person was deactivated when
// nothing changed. A whole User follows the same rules.

// badRequest is a refused body, named by its RFC 7644 section 3.12 keyword. It is ErrMalformed (400).
type badRequest string

const (
	errInvalidSyntax badRequest = "invalidSyntax"
	errInvalidPath   badRequest = "invalidPath"
	errInvalidValue  badRequest = "invalidValue"
	errNoTarget      badRequest = "noTarget"
	errMutability    badRequest = "mutability"
)

func (e badRequest) Error() string { return "invalid request: " + string(e) }

func (e badRequest) Is(target error) bool { return target == ErrMalformed }

// attributePath is an RFC 7644 path without its URN: an attribute, then a sub-attribute or a filter in brackets.
var attributePath = regexp.MustCompile(`^([a-z][a-z0-9$_-]*)(\.[a-z$][a-z0-9$_-]*)?(\[.*\](\.[a-z$][a-z0-9$_-]*)?)?$`)

// isKept reports whether the server stores the attribute and refuses a value it cannot store, by its plainName.
func isKept(name string) bool { return name == "active" || name == "username" || name == "externalid" }

// textBool is a boolean, or the text of one ("False"), as some clients send it. Anything else is an error.
type textBool bool

func (b *textBool) UnmarshalJSON(data []byte) error {
	switch strings.ToLower(string(data)) {
	case "true", `"true"`:
		*b = true
	case "false", `"false"`:
		*b = false
	default:
		return errors.New("not a boolean")
	}
	return nil
}

// apply reads one operation into p. A later operation on the same attribute wins, as if they ran in order.
func (p *Patch) apply(raw json.RawMessage) error {
	fields, err := object(raw)
	if err != nil {
		return err
	}
	if err := misplaced(fields, "op", "path", "value"); err != nil {
		return err
	}
	var op, path string
	if read(fields, map[string]any{"op": &op, "path": &path}) != nil {
		return errInvalidSyntax
	}
	remove := strings.EqualFold(op, "remove")
	if !remove && !strings.EqualFold(op, "replace") && !strings.EqualFold(op, "add") {
		return errInvalidSyntax
	}
	if path != "" {
		return p.set(path, fields["value"], remove)
	}
	if remove {
		return errNoTarget
	}
	attributes, err := object(fields["value"])
	if err != nil {
		return err
	}
	for name, value := range attributes {
		if err := p.set(name, value, false); err != nil {
			return err
		}
	}
	return nil
}

// set reads the change of one attribute into p, or nothing for an attribute this server does not keep.
func (p *Patch) set(path string, value json.RawMessage, remove bool) error {
	path = plainName(path)
	if strings.HasPrefix(path, "urn:") {
		// Another schema's attribute is not kept. One called active, or a name that only resembles the User schema's,
		// may be meant as the person's state.
		attribute, _, _ := strings.Cut(path, "[")
		attribute, _, _ = strings.Cut(attribute[strings.LastIndex(attribute, ":")+1:], ".")
		if attribute == "active" || strings.HasSuffix(path, ".active") || strings.ContainsAny(path, " \t\r\n") && !strings.Contains(path, "[") ||
			strings.HasPrefix(path, strings.ToLower(schemaUser)) || holdsActive(value) {
			return errInvalidPath
		}
		return nil
	}
	parts := attributePath.FindStringSubmatch(path)
	if parts == nil {
		return errInvalidPath
	}
	name := parts[1]
	switch {
	case name == "displayname" && name == path && !remove:
		if sent := text(value); sent != "" { // stored when it is a name (syncedName), never refused: access does not depend on it
			p.DisplayName = sent
		}
		return nil
	case !isKept(name):
		return nil
	case name != path:
		return errInvalidPath // it has no parts
	case remove:
		return errMutability // a person always has a state, a user name and an external id
	case name == "active":
		var active textBool
		if json.Unmarshal(value, &active) != nil {
			return errInvalidValue
		}
		p.Active, p.ActiveSet = bool(active), true
		return nil
	}
	var text string
	if json.Unmarshal(value, &text) != nil || !storable(text) {
		return errInvalidValue
	}
	if name == "username" {
		p.UserName = text
	} else {
		p.ExternalID = text
	}
	return nil
}

// holdsActive reports whether value is an object with a member called active.
func holdsActive(value json.RawMessage) bool {
	var members map[string]json.RawMessage
	_ = json.Unmarshal(value, &members) // not an object: no members
	for name := range members {
		if strings.EqualFold(name, "active") {
			return true
		}
	}
	return false
}
