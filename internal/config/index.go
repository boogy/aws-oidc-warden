package config

import (
	"regexp/syntax"
	"strings"
)

// issuerIndex buckets an issuer's RoleMappings by subject specificity; candidates are re-verified, bucket soundness is classifySubject's job.
type issuerIndex struct {
	exact   map[string][]*RoleMapping // subject pattern is a literal, whole string
	byOwner map[string][]*RoleMapping // subject pattern's first "owner/" segment is literal
	any     []*RoleMapping            // fully-generic pattern; always scanned
}

// authzIndex is the per-issuer index built by buildAuthzIndex.
type authzIndex map[string]*issuerIndex

// buildAuthzIndex buckets each mapping under its resolved Issuer by subject class, in declaration order for first-match-wins.
func buildAuthzIndex(mappings []*RoleMapping) authzIndex {
	idx := make(authzIndex)

	for _, m := range mappings {
		bucket, ok := idx[m.Issuer]
		if !ok {
			bucket = &issuerIndex{
				exact:   make(map[string][]*RoleMapping),
				byOwner: make(map[string][]*RoleMapping),
			}
			idx[m.Issuer] = bucket
		}

		switch m.subjectClass {
		case subjectExact:
			bucket.exact[m.subjectKey] = append(bucket.exact[m.subjectKey], m)
		case subjectOwner:
			bucket.byOwner[m.subjectKey] = append(bucket.byOwner[m.subjectKey], m)
		default:
			bucket.any = append(bucket.any, m)
		}
	}

	return idx
}

// subjectClass classifies a subject pattern for index bucketing.
type subjectClass int

const (
	subjectAny subjectClass = iota
	subjectExact
	subjectOwner
)

// classifySubject buckets a subject pattern as exact, byOwner (mandatory leading literal with '/'), or any.
func classifySubject(pattern string) (key string, class subjectClass) {
	re, err := parsePattern(pattern)
	if err != nil {
		return "", subjectAny
	}
	if lit, ok := literalOf(re); ok {
		return lit, subjectExact
	}
	if re.Op != syntax.OpConcat || len(re.Sub) == 0 {
		return "", subjectAny
	}
	if prefix, ok := literalOf(re.Sub[0]); ok {
		if before, _, ok := strings.Cut(prefix, "/"); ok {
			return before, subjectOwner
		}
	}
	return "", subjectAny
}

// ownerOf returns subject up to the first '/', or subject itself if none.
func ownerOf(subject string) string {
	if before, _, ok := strings.Cut(subject, "/"); ok {
		return before
	}
	return subject
}
