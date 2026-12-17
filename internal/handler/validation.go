package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// MaxBodyBytes is twice the largest token and role plus slack for the other fields and JSON escaping.
const MaxBodyBytes = 2*(MaxTokenLength+MaxRoleLength) + 4096

// validateRole parses role as an IAM role ARN in a recognized partition, in a form IAM can hold.
func validateRole(role string) (config.RoleRef, error) {
	if strings.TrimSpace(role) == "" {
		return config.RoleRef{}, ErrEmptyRole
	}
	if len(role) > MaxRoleLength {
		return config.RoleRef{}, ErrRoleTooLarge
	}
	if !slices.ContainsFunc(ValidPrefixes, func(p string) bool { return strings.HasPrefix(role, p) }) {
		return config.RoleRef{}, fmt.Errorf("role %q does not have a recognized AWS partition prefix: %w", utils.TruncateUntrusted(role), ErrInvalidRoleFormat)
	}
	ref, ok := config.ParseRoleARN(role)
	if !ok {
		return config.RoleRef{}, fmt.Errorf("role %q is not an ARN IAM can hold: %w", utils.TruncateUntrusted(role), ErrInvalidRoleFormat)
	}
	return ref, nil
}

// parseRole validates d.Role and keeps the parsed ref for the processor.
func (d *RequestData) parseRole() error {
	ref, err := validateRole(d.Role)
	d.ref = ref
	return err
}

// roleRef returns the ref parseRole kept, parsing again if Role changed or was never parsed.
func (d *RequestData) roleRef() (config.RoleRef, error) {
	if d.Role != "" && d.ref.ARN() == d.Role {
		return d.ref, nil
	}
	return validateRole(d.Role)
}

func validateToken(token string) error {
	if strings.TrimSpace(token) == "" {
		return ErrEmptyToken
	}
	if len(token) > MaxTokenLength {
		return ErrTokenTooLarge
	}
	return nil
}

// eventBody returns the raw request body, base64-decoding it when the front end flagged it so.
func eventBody(body string, isBase64 bool) (string, error) {
	if !isBase64 {
		return body, nil
	}
	if len(body) > base64.StdEncoding.EncodedLen(MaxBodyBytes) {
		return "", fmt.Errorf("request body too large: %w", ErrInvalidJSON)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("invalid base64 body: %w", ErrInvalidJSON)
	}
	return string(raw), nil
}

// decodeRequestBody bounds and decodes a JSON body; returns ErrInvalidJSON on failure.
func decodeRequestBody(body string) (*RequestData, error) {
	if strings.TrimSpace(body) == "" {
		return nil, fmt.Errorf("request body is empty: %w", ErrInvalidJSON)
	}
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("request body too large: %w", ErrInvalidJSON)
	}

	var data RequestData
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, fmt.Errorf("invalid JSON format: %w", ErrInvalidJSON)
	}
	return &data, nil
}

// ParseRoleOnlyRequestBody parses a delegated-mode request body, which needs only the role ARN.
func ParseRoleOnlyRequestBody(body string) (*RequestData, error) {
	data, err := decodeRequestBody(body)
	if err != nil {
		return nil, err
	}
	if err := data.parseRole(); err != nil {
		return nil, err
	}
	return data, nil
}

// ParseRequestBody parses and validates JSON request body into RequestData
func ParseRequestBody(body string) (*RequestData, error) {
	data, err := decodeRequestBody(body)
	if err != nil {
		return nil, err
	}

	if err := validateToken(data.Token); err != nil {
		return nil, err
	}
	if err := data.parseRole(); err != nil {
		return nil, err
	}
	return data, nil
}
