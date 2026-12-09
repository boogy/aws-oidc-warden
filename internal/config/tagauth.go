package config

import (
	"strings"
	"unicode"

	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// Authorize reports whether the role's IAM tags authorize claims for a
// verified (issuer, subject) pair. Only keys under the issuer's prefix are
// read (its own tag_prefix, else the global one).
//
// Requires at least one identity tag (`subject`, or legacy `repo`/
// `repo-owner`) that matches; every other present dimension tag must also
// match (AND). Values within one tag separated by spaces or `+` are OR'd.
//
// With >1 issuer configured, a role must also carry a matching `issuer` tag
// or it fails closed (no cross-issuer identity collision).
//
// Named dimension suffixes mirror role_mapping conditions and name GitHub
// claims; `claim.<name>` is the issuer-agnostic form for any other claim
// (e.g. `aow/claim.project_path`), read through claimText so it matches
// regardless of JSON type, and matched case-sensitively (IAM tag keys are
// stored verbatim).
//
// A key under the prefix that names no dimension (`aow/Branch`, `aow/brnach`),
// or under the prefix in another case (`AOW/branch`), denies.
//
// Tag matching is exact — no regex, unlike conditions.
func (t *TagAuth) Authorize(roleTags map[string]string, claims map[string]any, verifiedIssuer, subject string) bool {
	if t == nil || !t.Enabled {
		return false
	}
	p := t.prefixFor(verifiedIssuer)
	get := func(suffix string) (string, bool) {
		v, ok := roleTags[p+suffix]
		return v, ok
	}
	if t.unknownKey(roleTags, p) != "" {
		return false
	}
	claim := func(key string) string {
		s, _ := claims[key].(string)
		return s
	}
	// claimMatchesTag: a list claim matches if any element does; scalars go
	// through claimText so non-string JSON values compare too. Unreadable
	// (object/null/absent) never matches — fail-closed, claim.* only narrows.
	claimMatchesTag := func(key, tagVal string) bool {
		switch v := claims[key].(type) {
		case []any:
			for _, elem := range v {
				if s, ok := claimText(elem); ok && valueInList(s, tagVal) {
					return true
				}
			}
		case []string:
			for _, s := range v {
				if valueInList(s, tagVal) {
					return true
				}
			}
		default:
			if s, ok := claimText(v); ok {
				return valueInList(s, tagVal)
			}
		}
		return false
	}

	// Issuer gate: cross-issuer identity collision guard.
	issuerTag, hasIssuer := get("issuer")
	if hasIssuer {
		if !valueInList(verifiedIssuer, issuerTag) {
			return false
		}
	} else if t.multiIssuer {
		return false
	}

	// Identity gate: subject OR repo OR repo-owner. At least one must be
	// present and match.
	subjectTag, hasSubject := get("subject")
	repoTag, hasRepo := get("repo")
	ownerTag, hasOwner := get("repo-owner")
	if !hasSubject && !hasRepo && !hasOwner {
		return false
	}
	identityOK := (hasSubject && valueInList(subject, subjectTag)) ||
		(hasRepo && repoMatches(claim("repository"), repoTag, t.DefaultOrg)) ||
		(hasOwner && valueInList(claim("repository_owner"), ownerTag))
	if !identityOK {
		return false
	}

	// branch: match against the full ref or the short branch name.
	if v, ok := get("branch"); ok {
		ref := claim("ref")
		if !valueInList(ref, v) && !valueInList(utils.ExtractBranchFromRef(ref), v) {
			return false
		}
	}

	// Remaining single-claim dimensions (AND), matched exactly.
	for _, d := range tagDims {
		if v, ok := get(d.suffix); ok {
			if !valueInList(claim(d.claimKey), v) {
				return false
			}
		}
	}

	// `<prefix>claim.<name>` constrains raw claim <name> (AND); only
	// dimension available to a non-GitHub issuer beyond subject.
	claimPrefix := p + "claim."
	for key, tagVal := range roleTags {
		name, ok := strings.CutPrefix(key, claimPrefix)
		if !ok {
			continue
		}
		if !claimMatchesTag(name, tagVal) {
			return false
		}
	}
	return true
}

// tagDims are the single-claim dimension suffixes, matched exactly.
var tagDims = []struct{ suffix, claimKey string }{
	{"ref", "ref"},                   // exact full ref, e.g. refs/heads/main
	{"ref-type", "ref_type"},         // "branch" or "tag"
	{"event-name", "event_name"},     // e.g. "push", "pull_request"
	{"workflow-ref", "workflow_ref"}, // e.g. org/repo/.github/workflows/deploy.yml@refs/heads/main
	{"environment", "environment"},
	{"runner-environment", "runner_environment"},
	{"actor", "actor"},
}

func knownTagSuffix(suffix string) bool {
	switch suffix {
	case "issuer", "subject", "repo", "repo-owner", "branch":
		return true
	}
	for _, d := range tagDims {
		if d.suffix == suffix {
			return true
		}
	}
	return false
}

// UnknownKey returns the least role tag key under verifiedIssuer's prefix that
// names no dimension, or "" when there is none.
func (t *TagAuth) UnknownKey(roleTags map[string]string, verifiedIssuer string) string {
	if t == nil {
		return ""
	}
	return t.unknownKey(roleTags, t.prefixFor(verifiedIssuer))
}

func (t *TagAuth) unknownKey(roleTags map[string]string, p string) string {
	found := ""
	for key := range roleTags {
		suffix, ok := strings.CutPrefix(key, p)
		if !ok {
			if !t.miscasedPrefix(key, p) {
				continue
			}
		} else if validTagSuffix(suffix) || t.underNestedPrefix(key, p) {
			continue
		}
		if found == "" || key < found {
			found = key
		}
	}
	return found
}

// validTagSuffix reports whether suffix names a tag-auth dimension.
func validTagSuffix(suffix string) bool {
	return strings.HasPrefix(suffix, "claim.") || knownTagSuffix(suffix)
}

// miscasedPrefix reports whether key starts with p in another case and is no valid key of another configured prefix.
func (t *TagAuth) miscasedPrefix(key, p string) bool {
	if len(key) < len(p) || !strings.EqualFold(key[:len(p)], p) || validKeyUnder(key, t.TagPrefix) {
		return false
	}
	for _, q := range t.prefixByIssuer {
		if validKeyUnder(key, q) {
			return false
		}
	}
	return true
}

// validKeyUnder reports whether key is prefix q followed by a tag-auth dimension.
func validKeyUnder(key, q string) bool {
	rest, ok := strings.CutPrefix(key, q)
	return ok && validTagSuffix(rest)
}

// underNestedPrefix reports whether key is a valid key of a configured prefix longer than p that starts with p.
func (t *TagAuth) underNestedPrefix(key, p string) bool {
	nested := func(q string) bool {
		if len(q) <= len(p) || !strings.HasPrefix(q, p) {
			return false
		}
		return validKeyUnder(key, q)
	}
	if nested(t.TagPrefix) {
		return true
	}
	for _, q := range t.prefixByIssuer {
		if nested(q) {
			return true
		}
	}
	return false
}

// prefixFor returns the tag key prefix to read for verifiedIssuer: the
// issuer's own tag_prefix when it declares one, else the global TagPrefix.
func (t *TagAuth) prefixFor(verifiedIssuer string) string {
	if p, ok := t.prefixByIssuer[verifiedIssuer]; ok {
		return p
	}
	return t.TagPrefix
}

// tagValueSep reports whether r separates the OR'd values of one tag.
func tagValueSep(r rune) bool { return r == '+' || unicode.IsSpace(r) }

// valueInList reports whether claimVal exactly equals one of the values in
// tagVal. Empty claimVal never matches.
func valueInList(claimVal, tagVal string) bool {
	if claimVal == "" {
		return false
	}
	for v := range strings.FieldsFuncSeq(tagVal, tagValueSep) {
		if v == claimVal {
			return true
		}
	}
	return false
}

// repoMatches reports whether claimRepo matches the aow/repo tag value. A
// bare (no "/") token expands to "<defaultOrg>/<token>"; empty defaultOrg
// means bare tokens never match.
func repoMatches(claimRepo, tagVal, defaultOrg string) bool {
	if claimRepo == "" {
		return false
	}
	for want := range strings.FieldsFuncSeq(tagVal, tagValueSep) {
		if !strings.Contains(want, "/") {
			if defaultOrg == "" {
				continue
			}
			want = defaultOrg + "/" + want
		}
		if claimRepo == want {
			return true
		}
	}
	return false
}
