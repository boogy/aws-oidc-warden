package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// unmarshal is v.Unmarshal(out, decoderOptions(md)...) with a reflection-free fast path for role_mappings and role_groups.
func unmarshal(v *viper.Viper, out any, mappings *[]RoleMapping, groups *[]RoleGroup, md *mapstructure.Metadata) error {
	settings := allSettings(v)
	rms, rgs, fast := fastRoles(settings)
	if fast {
		delete(settings, "role_mappings")
		delete(settings, "role_groups")
	}

	cfg := &mapstructure.DecoderConfig{WeaklyTypedInput: true}
	for _, opt := range decoderOptions(md) {
		opt(cfg)
	}
	cfg.Result = out
	dec, err := mapstructure.NewDecoder(cfg)
	if err != nil {
		return err
	}
	if err := dec.Decode(settings); err != nil {
		return err
	}
	if fast {
		if rms != nil {
			*mappings = rms
		}
		if rgs != nil {
			*groups = rgs
		}
	}
	return nil
}

// allSettings is v.AllSettings() with a map-form role list as one raw element: viper drops the nulls and {} inside it.
func allSettings(v *viper.Viper) map[string]any {
	settings := v.AllSettings()
	for _, key := range []string{"role_mappings", "role_groups"} {
		if m, ok := v.Get(key).(map[string]any); ok && len(m) > 0 {
			settings[key] = []any{m}
		}
	}
	return settings
}

// fastRoles decodes settings' role_mappings and role_groups; ok is false if either holds a non-canonical value.
func fastRoles(settings map[string]any) (rms []RoleMapping, rgs []RoleGroup, ok bool) {
	if raw, has := settings["role_mappings"]; has {
		if rms, ok = fastList(raw, fastMapping); !ok {
			return nil, nil, false
		}
	}
	if raw, has := settings["role_groups"]; has {
		if rgs, ok = fastList(raw, fastGroup); !ok {
			return nil, nil, false
		}
	}
	return rms, rgs, true
}

func fastList[T any](raw any, one func(any) (T, bool)) ([]T, bool) {
	l, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]T, len(l))
	for i, e := range l {
		if out[i], ok = one(e); !ok {
			return nil, false
		}
	}
	return out, true
}

// fastFields calls set for each key of raw, failing on a non-map, a key viper did not lower-case, or a rejected value.
func fastFields(raw any, set func(k string, v any) bool) bool {
	m, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	for k, v := range m {
		if k != strings.ToLower(k) || !set(k, v) {
			return false
		}
	}
	return true
}

func fastMapping(raw any) (RoleMapping, bool) {
	var r RoleMapping
	ok := fastFields(raw, func(k string, v any) (ok bool) {
		switch k {
		case "subject":
			r.Subject, ok = fastPatterns(v)
		case "issuer":
			r.Issuer, ok = v.(string)
		case "session_policy":
			r.SessionPolicy, ok = fastNonEmpty(v)
		case "session_policy_file":
			r.SessionPolicyFile, ok = fastNonEmpty(v)
		case "roles":
			r.Roles, ok = fastList(v, fastRoleEntry)
		case "conditions":
			r.Conditions, ok = fastCondition(v)
		case "role_session_name":
			r.RoleSessionName, ok = v.(string)
		case "allow_session_name":
			r.AllowSessionName, ok = v.(bool)
		case "idp_token":
			r.IDPToken, ok = v.(bool)
		case "max_session_duration":
			r.MaxSessionDuration, ok = fastDuration(v)
		case "session_duration":
			r.SessionDuration, ok = fastDuration(v)
		case "session_tags":
			r.SessionTags, ok = fastStringMap(v)
		}
		return ok
	})
	return r, ok
}

func fastGroup(raw any) (RoleGroup, bool) {
	var g RoleGroup
	ok := fastFields(raw, func(k string, v any) (ok bool) {
		switch k {
		case "issuer":
			g.Issuer, ok = v.(string)
		case "subjects":
			g.Subjects, ok = fastList(v, fastString)
		case "defaults":
			g.Defaults, ok = fastDefaults(v)
		}
		return ok
	})
	return g, ok
}

func fastDefaults(raw any) (RoleGroupDefaults, bool) {
	var d RoleGroupDefaults
	ok := fastFields(raw, func(k string, v any) (ok bool) {
		switch k {
		case "roles":
			d.Roles, ok = fastList(v, fastRoleEntry)
		case "conditions":
			d.Conditions, ok = fastCondition(v)
		case "session_policy":
			d.SessionPolicy, ok = fastNonEmpty(v)
		case "session_policy_file":
			d.SessionPolicyFile, ok = fastNonEmpty(v)
		case "role_session_name":
			d.RoleSessionName, ok = v.(string)
		case "allow_session_name":
			d.AllowSessionName, ok = v.(bool)
		case "session_tags":
			d.SessionTags, ok = fastStringMap(v)
		case "idp_token":
			d.IDPToken, ok = v.(bool)
		case "max_session_duration":
			d.MaxSessionDuration, ok = fastDuration(v)
		case "session_duration":
			d.SessionDuration, ok = fastDuration(v)
		}
		return ok
	})
	return d, ok
}

func fastRoleEntry(raw any) (RoleEntry, bool) {
	if s, ok := raw.(string); ok {
		return RoleEntry{Role: strings.TrimSpace(s)}, true
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return RoleEntry{}, false
	}
	pattern := m["role_pattern"]
	hasRole, hasPattern := m["role"] != nil, pattern != nil
	if hasRole == hasPattern || (hasPattern && strings.TrimSpace(fmt.Sprint(pattern)) == "") {
		return RoleEntry{}, false
	}
	var r RoleEntry
	ok := fastFields(raw, func(k string, v any) (ok bool) {
		switch k {
		case "role":
			r.Role, ok = v.(string)
			r.Role = strings.TrimSpace(r.Role)
		case "role_pattern":
			r.RolePattern, ok = v.(string)
			r.RolePattern = strings.TrimSpace(r.RolePattern)
		case "allowed_accounts":
			r.AllowedAccounts, ok = fastList(v, fastString)
		case "conditions":
			r.Conditions, ok = fastCondition(v)
		case "session_policy":
			r.SessionPolicy, ok = fastPtr(fastString(v))
		case "session_policy_file":
			r.SessionPolicyFile, ok = fastPtr(fastString(v))
		case "role_session_name":
			r.RoleSessionName, ok = fastPtr(fastString(v))
		case "allow_session_name":
			r.AllowSessionName, ok = fastPtr(fastBool(v))
		case "idp_token":
			r.IDPToken, ok = fastPtr(fastBool(v))
		case "max_session_duration":
			r.MaxSessionDuration, ok = fastPtr(fastDuration(v))
		case "session_duration":
			r.SessionDuration, ok = fastPtr(fastDuration(v))
		case "session_tags":
			r.SessionTags, ok = fastStringMap(v)
		}
		return ok
	})
	return r, ok
}

func fastCondition(raw any) (*Condition, bool) {
	c := &Condition{}
	ok := fastFields(raw, func(k string, v any) (ok bool) {
		switch k {
		case "ref":
			c.Ref, ok = fastPatterns(v)
		case "ref_type":
			c.RefType, ok = fastPatterns(v)
		case "event_name":
			c.EventName, ok = fastPatterns(v)
		case "workflow_ref":
			c.WorkflowRef, ok = fastPatterns(v)
		case "actor":
			c.Actor, ok = fastPatterns(v)
		case "runner_environment":
			c.RunnerEnvironment, ok = fastPatterns(v)
		case "environment":
			c.Environment, ok = fastPatterns(v)
		case "all_of":
			c.AllOf, ok = fastList(v, fastCondition)
		case "any_of":
			c.AnyOf, ok = fastList(v, fastCondition)
		case "none_of":
			c.NoneOf, ok = fastList(v, fastCondition)
		case "claims":
			c.ExplicitClaims, ok = fastClaims(v)
		default:
			if c.Claims == nil {
				c.Claims = map[string]Patterns{}
			}
			c.Claims[k], ok = fastPatterns(v)
		}
		return ok
	})
	return c, ok
}

func fastClaims(raw any) (map[string]Patterns, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]Patterns, len(m))
	for k, v := range m {
		if out[k], ok = fastPatterns(v); !ok {
			return nil, false
		}
	}
	return out, true
}

func fastPatterns(raw any) (Patterns, bool) {
	if s, ok := raw.(string); ok {
		return Patterns{s}, true
	}
	l, ok := fastList(raw, fastString)
	return Patterns(l), ok
}

func fastString(raw any) (string, bool) {
	s, ok := raw.(string)
	return s, ok
}

// fastNonEmpty rejects an empty or whitespace-only string so the mapstructure path reports it.
func fastNonEmpty(raw any) (string, bool) {
	s, ok := raw.(string)
	return s, ok && strings.TrimSpace(s) != ""
}

func fastBool(raw any) (bool, bool) {
	b, ok := raw.(bool)
	return b, ok
}

func fastDuration(raw any) (time.Duration, bool) {
	s, ok := raw.(string)
	if !ok {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	return d, err == nil
}

func fastStringMap(raw any) (map[string]string, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if out[k], ok = v.(string); !ok {
			return nil, false
		}
	}
	return out, true
}

func fastPtr[T any](v T, ok bool) (*T, bool) {
	if !ok {
		return nil, false
	}
	return &v, true
}
