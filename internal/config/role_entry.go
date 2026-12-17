package config

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/go-viper/mapstructure/v2"
)

// RoleEntry is one item of a roles list: a bare role ARN or @role_set, or an
// object (role or role_pattern) whose non-nil settings replace the entry's value for that role.
type RoleEntry struct {
	Role               string            `mapstructure:"role"                 json:"role"`
	RolePattern        string            `mapstructure:"role_pattern"         json:"role_pattern,omitempty"`
	AllowedAccounts    []string          `mapstructure:"allowed_accounts"     json:"allowed_accounts"` // nil = no list; an empty list must survive the clone
	Conditions         *Condition        `mapstructure:"conditions"           json:"conditions,omitempty"`
	SessionPolicy      *string           `mapstructure:"session_policy"       json:"session_policy,omitempty"`
	SessionPolicyFile  *string           `mapstructure:"session_policy_file"  json:"session_policy_file,omitempty"`
	RoleSessionName    *string           `mapstructure:"role_session_name"    json:"role_session_name,omitempty"`
	AllowSessionName   *bool             `mapstructure:"allow_session_name"   json:"allow_session_name,omitempty"`
	IDPToken           *bool             `mapstructure:"idp_token"            json:"idp_token,omitempty"`
	MaxSessionDuration *time.Duration    `mapstructure:"max_session_duration" json:"max_session_duration,omitempty"`
	SessionDuration    *time.Duration    `mapstructure:"session_duration"     json:"session_duration,omitempty"`
	SessionTags        map[string]string `mapstructure:"session_tags"         json:"session_tags"` // nil = inherit; an empty map must survive the clone
}

var (
	roleEntryType      = reflect.TypeFor[RoleEntry]()
	roleEntrySliceType = reflect.SliceOf(roleEntryType)
)

// roleEntryHookFunc splits a scalar `roles: "a,b"`, decodes a bare string into {role: s}, and rejects a present-but-empty key.
func roleEntryHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		if s, ok := data.(string); ok && to == roleEntrySliceType {
			// StringToSliceHookFunc splits only for []string targets.
			if s == "" {
				return []string{}, nil
			}
			return strings.Split(s, ","), nil
		}
		if to != roleEntryType {
			return data, nil
		}
		switch v := data.(type) {
		case string:
			return map[string]any{"role": strings.TrimSpace(v)}, nil
		case map[string]any:
			hasRole, hasPattern := v["role"] != nil, v["role_pattern"] != nil
			if hasRole == hasPattern {
				return nil, errors.New("role object needs exactly one of `role` or `role_pattern`")
			}
			if s, ok := v["role"].(string); ok {
				v = maps.Clone(v)
				v["role"] = strings.TrimSpace(s)
				data = v
			}
			if s, ok := v["role_pattern"].(string); ok {
				if s = strings.TrimSpace(s); s == "" {
					return nil, errors.New("role_pattern must not be empty")
				}
				v = maps.Clone(v)
				v["role_pattern"] = s
				data = v
			}
			for _, key := range utils.SortedKeys(v) {
				if v[key] == nil && key != "role" && key != "role_pattern" {
					return nil, fmt.Errorf("role setting %q is present but empty", key)
				}
			}
		}
		return data, nil
	}
}

type overrideGroup int

const (
	groupConditions overrideGroup = iota
	groupPolicy
	groupName
	groupDuration
	groupSessionDuration
	groupIDPToken
	groupTags
	groupCount
)

var overrideGroupNames = [groupCount]string{
	"conditions",
	"session_policy/session_policy_file",
	"role_session_name/allow_session_name",
	"max_session_duration",
	"session_duration",
	"idp_token",
	"session_tags",
}

func (r RoleEntry) overrides() [groupCount]bool {
	return [groupCount]bool{
		groupConditions:      r.Conditions != nil,
		groupPolicy:          r.SessionPolicy != nil || r.SessionPolicyFile != nil,
		groupName:            r.RoleSessionName != nil || r.AllowSessionName != nil,
		groupDuration:        r.MaxSessionDuration != nil,
		groupSessionDuration: r.SessionDuration != nil,
		groupIDPToken:        r.IDPToken != nil,
		groupTags:            r.SessionTags != nil,
	}
}

func (r RoleEntry) hasOverride() bool {
	o := r.overrides()
	return slices.Contains(o[:], true)
}

// validate rejects a present-but-empty override; allow_session_name: false is not empty and clears an inherited name.
func (r RoleEntry) validate() error {
	switch {
	case r.AllowedAccounts != nil && r.RolePattern == "":
		return errors.New("allowed_accounts requires role_pattern")
	case r.SessionPolicy != nil && strings.TrimSpace(*r.SessionPolicy) == "":
		return errors.New("session_policy must not be empty")
	case r.SessionPolicyFile != nil && strings.TrimSpace(*r.SessionPolicyFile) == "":
		return errors.New("session_policy_file must not be empty")
	case r.RoleSessionName != nil && *r.RoleSessionName == "":
		return errors.New("role_session_name must not be empty")
	case r.MaxSessionDuration != nil && *r.MaxSessionDuration == 0:
		return errors.New("max_session_duration must not be 0")
	case r.SessionDuration != nil && *r.SessionDuration == 0:
		return errors.New("session_duration must not be 0")
	case r.SessionTags != nil && len(r.SessionTags) == 0:
		return errors.New("session_tags must not be empty")
	}
	return nil
}

func valueOf[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// overlay returns m with this role's overrides applied; each group is replaced as a unit.
func (r RoleEntry) overlay(m RoleMapping) RoleMapping {
	g := r.overrides()
	if g[groupConditions] {
		m.Conditions = r.Conditions
		m.roleConditions = true
	}
	if g[groupPolicy] {
		m.SessionPolicy, m.SessionPolicyFile = valueOf(r.SessionPolicy), valueOf(r.SessionPolicyFile)
	}
	if g[groupName] {
		m.RoleSessionName, m.AllowSessionName = valueOf(r.RoleSessionName), valueOf(r.AllowSessionName)
	}
	if g[groupDuration] {
		m.MaxSessionDuration = *r.MaxSessionDuration
	}
	if g[groupSessionDuration] {
		m.SessionDuration = *r.SessionDuration
	}
	if g[groupIDPToken] {
		m.IDPToken = *r.IDPToken
	}
	if g[groupTags] {
		m.SessionTags = r.SessionTags
	}
	return m
}

// entrySets reports which override groups the entry itself sets; false values are indistinguishable from unset.
func (m RoleMapping) entrySets() [groupCount]bool {
	return [groupCount]bool{
		groupConditions:      m.Conditions != nil,
		groupPolicy:          m.SessionPolicy != "" || m.SessionPolicyFile != "",
		groupName:            m.RoleSessionName != "" || m.AllowSessionName,
		groupDuration:        m.MaxSessionDuration != 0,
		groupSessionDuration: m.SessionDuration != 0,
		groupIDPToken:        m.IDPToken,
		groupTags:            len(m.SessionTags) > 0,
	}
}

func (e RoleEntry) label() string {
	return cmp.Or(e.Role, e.RolePattern)
}

// expandRoles resolves m.Roles into effective mappings: one per role with overrides, one for the rest.
func (c *Config) expandRoles(m RoleMapping, source string, i int, rolesField string, rc regexCache) ([]RoleMapping, error) {
	wrap := func(err error) error {
		return fmt.Errorf("%s[%d]: %w", source, i, err)
	}

	resolved := make([][]string, len(m.Roles))
	patterns := make([]*rolePattern, len(m.Roles))
	counts := make(map[string]int)
	firstPattern := make(map[string]int)
	for ri, e := range m.Roles {
		if err := e.validate(); err != nil {
			return nil, wrap(fmt.Errorf("%s[%d]: %w", rolesField, ri, err))
		}
		if e.RolePattern != "" {
			p, err := parseRolePattern(e.RolePattern, e.AllowedAccounts, rc)
			if err != nil {
				return nil, wrap(fmt.Errorf("%s[%d]: %w", rolesField, ri, err))
			}
			key := "\x00pattern\x00" + p.label + "\x00" + strings.Join(p.accountKeys(), ",")
			if first, dup := firstPattern[key]; dup {
				if e.hasOverride() || m.Roles[first].hasOverride() {
					return nil, wrap(fmt.Errorf("%s[%d]: role_pattern %q has its own settings and appears more than once in this entry", rolesField, ri, e.RolePattern))
				}
				continue
			}
			firstPattern[key] = ri
			patterns[ri] = p
			continue
		}
		arns, err := c.resolveRoleSet([]string{e.Role})
		if err != nil {
			return nil, wrap(fmt.Errorf("%s[%d]: %w", rolesField, ri, err))
		}
		resolved[ri] = arns
		keys := make([]string, len(arns))
		for ai, arn := range arns {
			keys[ai] = roleIdentityKey(arn)
		}
		for _, key := range slices.Compact(slices.Sorted(slices.Values(keys))) {
			counts[key]++
		}
	}

	for ri, e := range m.Roles {
		for _, arn := range resolved[ri] {
			ref, ok := parseRoleRef(arn)
			if !ok {
				continue
			}
			for pi, p := range patterns {
				if p != nil && (e.hasOverride() || m.Roles[pi].hasOverride()) && ref.partition == p.partition && p.coversName(ref) {
					return nil, wrap(fmt.Errorf("role %q is also covered by role_pattern %q in this entry, and one of them has its own settings", arn, p.label))
				}
			}
		}
	}
	for pi, p := range patterns {
		for pj := pi + 1; p != nil && pj < len(patterns); pj++ {
			if q := patterns[pj]; q != nil && (m.Roles[pi].hasOverride() || m.Roles[pj].hasOverride()) && !p.disjoint(q) {
				return nil, wrap(fmt.Errorf("role_pattern %q and role_pattern %q may cover the same role in this entry, and one of them has its own settings", p.label, q.label))
			}
		}
	}

	var plain []string
	var plainPatterns []*rolePattern
	var overridden []int
	inherits := [groupCount]bool{}
	for ri, e := range m.Roles {
		if e.hasOverride() {
			overridden = append(overridden, ri)
			for _, arn := range resolved[ri] {
				if counts[roleIdentityKey(arn)] > 1 {
					return nil, wrap(fmt.Errorf("role %q has its own settings and appears more than once in this entry", arn))
				}
			}
		} else {
			plain = append(plain, resolved[ri]...)
			if patterns[ri] != nil {
				plainPatterns = append(plainPatterns, patterns[ri])
			}
		}
		for g, set := range e.overrides() {
			if !set {
				inherits[g] = true
			}
		}
	}

	for g, set := range m.entrySets() {
		if set && !inherits[g] {
			return nil, wrap(fmt.Errorf("entry-level %s is overridden on every role, so no role inherits it", overrideGroupNames[g]))
		}
	}

	var pieces []RoleMapping
	if len(plain) > 0 || len(plainPatterns) > 0 {
		base := m
		base.Roles, base.grantedRoles, base.rolePatterns = nil, plain, plainPatterns
		pieces = append(pieces, base)
	}
	for _, ri := range overridden {
		e := m.Roles[ri]
		piece := e.overlay(m)
		piece.Roles, piece.grantedRoles, piece.roleLabel = nil, resolved[ri], e.label()
		if patterns[ri] != nil {
			piece.rolePatterns = []*rolePattern{patterns[ri]}
		}
		if e.IDPToken != nil && !*e.IDPToken && piece.MaxSessionDuration > IdPDefaultMaxSessionDuration {
			return nil, wrap(fmt.Errorf("role %q sets idp_token: false but max_session_duration over 1h requires the IdP", e.label()))
		}
		if e.IDPToken != nil && !*e.IDPToken && c.IdP != nil && c.IdP.Only {
			return nil, wrap(fmt.Errorf("role %q sets idp_token: false but idp.only routes every role through the IdP", e.label()))
		}
		pieces = append(pieces, piece)
	}

	if m.Conditions == nil && slices.ContainsFunc(m.Roles, func(e RoleEntry) bool { return e.Conditions != nil }) {
		for ri, e := range m.Roles {
			if e.Conditions != nil {
				continue
			}
			roles, roleAttr := resolved[ri], "roleArn"
			if patterns[ri] != nil {
				roles, roleAttr = []string{e.RolePattern}, "rolePattern"
			}
			for _, arn := range roles {
				logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
					"role has no conditions while other roles in the same entry do; any matching subject can assume it",
					slog.String("warning", "unconditional_role_beside_conditioned"),
					slog.String("source", fmt.Sprintf("%s[%d]", source, i)),
					slog.String(roleAttr, arn))
			}
		}
	}
	return pieces, nil
}
