package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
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
	UserName   string
	Active     bool
	ActiveSet  bool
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
}

func ParseUser(data []byte) (User, error) {
	if !json.Valid(data) {
		return User{}, ErrMalformed
	}
	var raw struct {
		Schemas    []string `json:"schemas"`
		ID         string   `json:"id"`
		ExternalID string   `json:"externalId"`
		UserName   string   `json:"userName"`
		Active     *bool    `json:"active"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return User{}, ErrMalformed
	}
	if !hasSchema(raw.Schemas, schemaUser) || raw.UserName == "" {
		return User{}, ErrMalformed
	}
	externalID := raw.ExternalID
	if externalID == "" {
		externalID = raw.ID
	}
	if externalID == "" {
		return User{}, ErrMalformed
	}
	user := User{Schemas: append([]string(nil), raw.Schemas...), ID: raw.ID, ExternalID: externalID, UserName: raw.UserName, Active: true}
	if raw.Active != nil {
		user.Active = *raw.Active
		user.ActiveSet = true
	}
	return user, nil
}

func ParseGroup(data []byte) (Group, error) {
	if !json.Valid(data) {
		return Group{}, ErrMalformed
	}
	var raw struct {
		Schemas     []string `json:"schemas"`
		ID          string   `json:"id"`
		ExternalID  string   `json:"externalId"`
		DisplayName string   `json:"displayName"`
		Members     []struct {
			Value string `json:"value"`
			Type  string `json:"type"`
		} `json:"members"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Group{}, ErrMalformed
	}
	if !hasSchema(raw.Schemas, schemaGroup) || strings.TrimSpace(raw.DisplayName) == "" {
		return Group{}, ErrMalformed
	}
	externalID := raw.ExternalID
	if externalID == "" {
		externalID = raw.ID
	}
	if externalID == "" {
		return Group{}, ErrMalformed
	}
	group := Group{Schemas: append([]string(nil), raw.Schemas...), ID: raw.ID, ExternalID: externalID, DisplayName: raw.DisplayName}
	for _, member := range raw.Members {
		if member.Value == "" {
			return Group{}, ErrMalformed
		}
		group.Members = append(group.Members, Member{Value: member.Value, Type: member.Type})
	}
	return group, nil
}

func ParsePatch(data []byte) (Patch, error) {
	if len(bytes.TrimSpace(data)) == 0 || !json.Valid(data) {
		return Patch{}, ErrMalformed
	}
	var raw struct {
		Schemas    []string `json:"schemas"`
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Patch{}, ErrMalformed
	}
	if hasSchema(raw.Schemas, schemaUser) {
		user, err := ParseUser(data)
		if err != nil {
			return Patch{}, err
		}
		return Patch{Active: user.Active, ActiveSet: user.ActiveSet, UserName: user.UserName}, nil
	}
	if !hasSchema(raw.Schemas, schemaPatch) {
		return Patch{}, ErrMalformed
	}
	var patch Patch
	for _, op := range raw.Operations {
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			return Patch{}, ErrMalformed
		}
		if op.Path != "active" {
			continue
		}
		var active bool
		if err := json.Unmarshal(op.Value, &active); err != nil {
			return Patch{}, ErrMalformed
		}
		patch.Active = active
		patch.ActiveSet = true
	}
	return patch, nil
}

func hasSchema(schemas []string, want string) bool {
	for _, schema := range schemas {
		if schema == want {
			return true
		}
	}
	return false
}
