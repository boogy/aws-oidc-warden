package config

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// This file holds Validate()'s advisory checks (WARN-only, typo detection): a
// condition key naming a claim the issuer never issues, and an unescaped dot.

// githubClaimNames is the claim vocabulary of a GitHub Actions OIDC token:
// every json tag on types.Claims (what the github provider unmarshals into)
// plus GitHub claims with no struct field.
var githubClaimNames = buildGitHubClaimNames()

func buildGitHubClaimNames() map[string]bool {
	names := make(map[string]bool, 32)
	var walk func(reflect.Type)
	walk = func(t reflect.Type) {
		for f := range t.Fields() {
			if f.Anonymous && f.Type.Kind() == reflect.Struct {
				walk(f.Type)
				continue
			}
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if tag != "" && tag != "-" {
				names[strings.ToLower(tag)] = true
			}
		}
	}
	walk(reflect.TypeFor[types.Claims]())

	// Claims GitHub issues that types.Claims does not model as a field.
	for _, extra := range []string{"check_run_id", "environment", "environment_node_id", "enterprise", "enterprise_id", "issuer_scope"} {
		names[extra] = true
	}
	return names
}

// knownClaimsFor returns the claim vocabulary for the unknown-claim check, or
// nil to skip it. Only `provider: github` has a fixed vocabulary; a generic
// issuer's claims are whatever its provider mints.
func knownClaimsFor(iss *IssuerConfig) map[string]bool {
	if iss == nil || iss.Provider != "github" {
		return nil
	}
	known := make(map[string]bool, len(githubClaimNames)+8)
	for name := range githubClaimNames {
		known[name] = true
	}
	for _, claim := range iss.ClaimMappings {
		known[strings.ToLower(claim)] = true
	}
	for _, claim := range iss.RequiredClaims {
		known[strings.ToLower(claim)] = true
	}
	for _, claim := range iss.SessionTags {
		known[strings.ToLower(claim)] = true
	}
	return known
}

// withSessionTagClaims widens known with the claims a mapping's own
// session_tags name, so a mapping that both tags and gates on a claim outside
// the issuer's vocabulary is not warned about. Copies rather than mutating:
// known is shared by every mapping bound to the issuer.
func withSessionTagClaims(known map[string]bool, tags map[string]string) map[string]bool {
	if known == nil || len(tags) == 0 {
		return known
	}
	out := maps.Clone(known)
	for _, claim := range tags {
		out[strings.ToLower(claim)] = true
	}
	return out
}

// unknownTagClaims lists, sorted, the tag claims outside known that cond names: the only part of tags that changes the warning set.
func unknownTagClaims(known map[string]bool, tags map[string]string, cond *Condition) string {
	var out []string
	for _, claim := range tags {
		if known != nil && !known[strings.ToLower(claim)] && conditionNamesClaim(cond, claim) {
			out = append(out, claim)
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), ",")
}

func conditionNamesClaim(cond *Condition, claim string) bool {
	if cond == nil {
		return false
	}
	for _, m := range []map[string]Patterns{cond.Claims, cond.ExplicitClaims} {
		for name := range m {
			if strings.EqualFold(name, claim) {
				return true
			}
		}
	}
	for _, group := range [][]*Condition{cond.AllOf, cond.AnyOf, cond.NoneOf} {
		for _, child := range group {
			if conditionNamesClaim(child, claim) {
				return true
			}
		}
	}
	return false
}

// warnConditionKeys walks a whole condition tree warning once per unknown
// claim name. where identifies the mapping, path the node within it.
func warnConditionKeys(cond *Condition, path, where string, known map[string]bool) {
	if known == nil {
		return
	}
	warnConditionKeysAt(cond, path, where, known, false)
}

// warnConditionKeysAt flips underNoneOf on each none_of, as evaluation does: a typo fails open only at odd depth.
func warnConditionKeysAt(cond *Condition, path, where string, known map[string]bool, underNoneOf bool) {
	if cond == nil {
		return
	}

	warnUnknownClaims(cond.Claims, path, where, known, underNoneOf)
	warnUnknownClaims(cond.ExplicitClaims, path+".claims", where, known, underNoneOf)

	warnConditionGroup(cond.AllOf, path, "all_of", where, known, underNoneOf)
	warnConditionGroup(cond.AnyOf, path, "any_of", where, known, underNoneOf)
	warnConditionGroup(cond.NoneOf, path, "none_of", where, known, !underNoneOf)
}

// warnUnknownClaims flags a claim name the issuer does not issue.
func warnUnknownClaims(claims map[string]Patterns, prefix, where string, known map[string]bool, underNoneOf bool) {
	msg := "condition references a claim this issuer does not issue; it can never match — check the spelling"
	code := "condition_unknown_claim"
	if underNoneOf {
		msg = "none_of references a claim this issuer does not issue; it can never match, so this member can never veto and the mapping authorizes what it was meant to refuse — check the spelling"
		code = "condition_none_of_unknown_claim"
	}
	for _, claim := range utils.SortedKeys(claims) {
		if !known[strings.ToLower(claim)] && !isGitHubRepoProperty(claim) {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning, msg,
				slog.String("warning", code),
				slog.String("mapping", where),
				slog.String("key", prefix+"."+claim))
		}
	}
}

// isGitHubRepoProperty reports whether claim is a GitHub repository custom-property claim.
func isGitHubRepoProperty(claim string) bool {
	rest, ok := strings.CutPrefix(claim, "repo_property_")
	return ok && rest != ""
}

func warnConditionGroup(nodes []*Condition, path, name, where string, known map[string]bool, underNoneOf bool) {
	for i, child := range nodes {
		warnConditionKeysAt(child, fmt.Sprintf("%s.%s[%d]", path, name, i), where, known, underNoneOf)
	}
}

// warnUnescapedDot flags a pattern that reads as a literal but whose bare `.` matches any character.
func warnUnescapedDot(pattern string, attrs ...slog.Attr) {
	tree, err := parsePattern(pattern)
	if err != nil || !literalWithBareDot(tree) {
		return
	}
	logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
		"pattern has an unescaped dot, which matches any character; write \\. for a literal dot",
		append([]slog.Attr{slog.String("warning", "pattern_unescaped_dot"), slog.String("pattern", pattern)}, attrs...)...)
}

// literalWithBareDot reports whether tree is only literal runs and at least one unquantified any-character node.
func literalWithBareDot(tree *syntax.Regexp) bool {
	if tree.Op != syntax.OpConcat {
		return false
	}
	lit, dot := false, false
	for _, sub := range tree.Sub {
		switch sub.Op {
		case syntax.OpLiteral:
			lit = true
		case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			dot = true
		default:
			return false
		}
	}
	return lit && dot
}
