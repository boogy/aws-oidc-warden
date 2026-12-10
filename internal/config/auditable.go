package config

import "strings"

// auditableClaimsFor returns the raw claim names an issuer's config references, as written and lower-cased.
func auditableClaimsFor(issuer string, spec *IssuerConfig, mappings []*RoleMapping) map[string]bool {
	out := make(map[string]bool)
	add := func(name string) {
		if name == "" {
			return
		}
		out[name] = true
		out[strings.ToLower(name)] = true
	}

	if spec != nil {
		for _, claimName := range spec.ClaimMappings {
			add(claimName)
		}
		for _, claimName := range spec.RequiredClaims {
			add(claimName)
		}
		for _, claimName := range spec.SessionTags {
			add(claimName)
		}
	}

	for _, m := range mappings {
		if m.Issuer != issuer {
			continue
		}
		for _, claimName := range m.SessionTags {
			add(claimName)
		}
		collectConditionClaims(m.Conditions, add)
	}
	return out
}

// collectConditionClaims reports every claim name c gates on, including
// inside nested all_of/any_of/none_of. Walks the declared tree, not compiled
// predicates, so it stays correct if a pattern failed to compile.
func collectConditionClaims(c *Condition, add func(string)) {
	if c == nil {
		return
	}
	for _, np := range c.namedClaimPatterns() {
		if len(np.patterns) > 0 {
			add(np.claim)
		}
	}
	for name := range c.Claims {
		add(name)
	}
	for name := range c.ExplicitClaims {
		add(name)
	}
	for _, group := range [][]*Condition{c.AllOf, c.AnyOf, c.NoneOf} {
		for _, member := range group {
			collectConditionClaims(member, add)
		}
	}
}

// AuditableClaims reports whether claimName is referenced by the issuer's config; an unknown issuer matches nothing.
func (c *Config) AuditableClaims(issuer, claimName string) bool {
	set, ok := c.auditable[issuer]
	if !ok {
		return false
	}
	if set[claimName] {
		return true
	}
	return set[strings.ToLower(claimName)]
}
