package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/directory"
)

const (
	schemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

var ErrMalformed = errors.New("malformed schema")

type User struct {
	Schemas    []string
	ID         string
	ExternalID string
	// ExternalIDSet is false when the client sent no externalId and ExternalID is its id instead: good enough to create
	// a user, never to change one.
	ExternalIDSet bool
	UserName      string
	// DisplayName is the person's real name as the client sent it (realName), "" when it sent none.
	DisplayName string
	Active      bool
	ActiveSet   bool
}

type Member struct {
	Value string
	Type  string
}

type Group struct {
	Schemas     []string
	ID          string
	ExternalID  string
	DisplayName string
	Members     []Member
}

type Patch struct {
	Active    bool
	ActiveSet bool
	UserName  string
	// ExternalID is the external id the patch sets, "" when it sets none.
	ExternalID string
	// DisplayName is the displayName the patch carries, as sent: it may be a login. "" when it carries none.
	DisplayName string
}

// object reads one JSON object. Attribute names ignore case, and the User schema's URN in front of one changes nothing
// (RFC 7644 section 3.10): "active", "Active" and "urn:ietf:params:scim:schemas:core:2.0:User:active" are one name. A
// name that comes twice is refused, because the two may disagree and one of them would be lost.
func object(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, errInvalidValue
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errInvalidSyntax
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errInvalidSyntax
		}
		name := plainName(token.(string))
		if _, twice := members[name]; twice {
			return nil, errInvalidSyntax
		}
		members[name] = value
	}
	return members, nil
}

// plainName is an attribute's name in lower case, without the User schema's URN.
func plainName(name string) string {
	return strings.TrimPrefix(strings.ToLower(name), strings.ToLower(schemaUser)+":")
}

// read decodes the named members into the given places. One that is absent, or null, leaves its place as it is.
func read(members map[string]json.RawMessage, into map[string]any) error {
	for name, place := range into {
		if raw, ok := members[name]; ok && json.Unmarshal(raw, place) != nil {
			return ErrMalformed
		}
	}
	return nil
}

// storable reports whether the principals table can hold text as a name.
func storable(text string) bool {
	return text != "" && len(text) <= maxPrincipalField && !strings.Contains(text, "\x00")
}

func ParseUser(data []byte) (User, error) {
	if !json.Valid(data) {
		return User{}, ErrMalformed
	}
	members, err := object(data)
	if err != nil {
		return User{}, err
	}
	var (
		user   User
		active *textBool
	)
	if err := read(members, map[string]any{"schemas": &user.Schemas, "id": &user.ID, "externalid": &user.ExternalID, "username": &user.UserName, "active": &active}); err != nil {
		return User{}, err
	}
	if !hasSchema(user.Schemas, schemaUser) || user.UserName == "" {
		return User{}, ErrMalformed
	}
	var others Patch
	for name, value := range members {
		if !isKept(name) { // it may still be meant as one of the kept attributes
			if err := others.set(name, value, false); err != nil {
				return User{}, err
			}
		}
	}
	user.DisplayName = realName(others.DisplayName, members["name"], user.UserName)
	user.ExternalIDSet = user.ExternalID != ""
	if !user.ExternalIDSet {
		user.ExternalID = user.ID
	}
	if user.ExternalID == "" {
		return User{}, ErrMalformed
	}
	if !storable(user.UserName) || !storable(user.ExternalID) {
		return User{}, errInvalidValue
	}
	user.Active = active == nil || bool(*active)
	user.ActiveSet = active != nil
	return user, nil
}

func ParseGroup(data []byte) (Group, error) {
	if !json.Valid(data) {
		return Group{}, ErrMalformed
	}
	members, err := object(data)
	if err != nil {
		return Group{}, err
	}
	var (
		group Group
		list  []json.RawMessage
	)
	if err := read(members, map[string]any{"schemas": &group.Schemas, "id": &group.ID, "externalid": &group.ExternalID, "displayname": &group.DisplayName, "members": &list}); err != nil {
		return Group{}, err
	}
	if !hasSchema(group.Schemas, schemaGroup) || strings.TrimSpace(group.DisplayName) == "" {
		return Group{}, ErrMalformed
	}
	if group.ExternalID == "" {
		group.ExternalID = group.ID
	}
	if group.ExternalID == "" {
		return Group{}, ErrMalformed
	}
	if !storable(group.ExternalID) || !storable(group.DisplayName) {
		return Group{}, errInvalidValue
	}
	for _, raw := range list {
		fields, err := object(raw)
		if err != nil {
			return Group{}, err
		}
		var member Member
		if err := read(fields, map[string]any{"value": &member.Value, "type": &member.Type}); err != nil || member.Value == "" {
			return Group{}, ErrMalformed
		}
		group.Members = append(group.Members, member)
	}
	return group, nil
}

func ParsePatch(data []byte) (Patch, error) {
	if !json.Valid(data) {
		return Patch{}, ErrMalformed
	}
	members, err := object(data)
	if err != nil {
		return Patch{}, err
	}
	var (
		schemas    []string
		operations []json.RawMessage
	)
	if err := read(members, map[string]any{"schemas": &schemas, "operations": &operations}); err != nil {
		return Patch{}, err
	}
	if hasSchema(schemas, schemaUser) {
		// A body that is both a User and a list of operations would lose one of the two.
		if _, both := members["operations"]; both || hasSchema(schemas, schemaPatch) {
			return Patch{}, errInvalidSyntax
		}
		user, err := ParseUser(data)
		if err != nil {
			return Patch{}, err
		}
		if _, named := members["active"]; named && !user.ActiveSet { // null
			return Patch{}, errInvalidValue
		}
		patch := Patch{Active: user.Active, ActiveSet: user.ActiveSet, UserName: user.UserName, DisplayName: user.DisplayName}
		if user.ExternalIDSet {
			patch.ExternalID = user.ExternalID
		}
		return patch, nil
	}
	if !hasSchema(schemas, schemaPatch) {
		return Patch{}, ErrMalformed
	}
	if len(operations) == 0 {
		return Patch{}, errInvalidSyntax
	}
	if err := misplaced(members, "schemas", "operations"); err != nil {
		return Patch{}, err
	}
	var patch Patch
	for _, op := range operations {
		if err := patch.apply(op); err != nil {
			return Patch{}, err
		}
	}
	return patch, nil
}

// realName is the first real name a User carries: its displayName, then name.formatted, then the given and the family
// name. A login is never one (directory.RealName), and a value of another type is left out: a sync never fails on it.
func realName(display string, name json.RawMessage, login string) string {
	var parts struct {
		Formatted json.RawMessage `json:"formatted"`
		Given     json.RawMessage `json:"givenName"`
		Family    json.RawMessage `json:"familyName"`
	}
	_ = json.Unmarshal(name, &parts) // not an object: every part stays empty
	for _, candidate := range []string{display, text(parts.Formatted), text(parts.Given) + " " + text(parts.Family)} {
		if found := directory.RealName(candidate, login); found != "" {
			return found
		}
	}
	return ""
}

// text is raw as a JSON string without its outer spaces, "" for anything else.
func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// misplaced refuses a PatchOp body, or one of its operations, that names a kept attribute in a member of its own, or
// inside the object of a schema's URN: no operation makes that change, so it would be lost. The members called own belong
// there. Any other member is left alone.
func misplaced(members map[string]json.RawMessage, own ...string) error {
	for member, value := range members {
		if slices.Contains(own, member) {
			continue
		}
		names := nameParts(member)
		if strings.HasPrefix(member, "urn:") {
			var inner map[string]json.RawMessage
			_ = json.Unmarshal(value, &inner) // not an object: no members
			for name := range inner {
				names = append(names, nameParts(plainName(name))...)
			}
		}
		for _, name := range names {
			if isKept(name) { // a change outside the operations
				return errInvalidSyntax
			}
		}
	}
	return nil
}

// nameParts splits a member's name at every character that no attribute name holds: "active.value" names active.
func nameParts(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("$_-", r)
	})
}

func hasSchema(schemas []string, want string) bool {
	for _, schema := range schemas {
		if schema == want {
			return true
		}
	}
	return false
}
