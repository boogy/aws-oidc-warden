package config

import (
	"slices"
)

// patternIndex finds the role patterns that may cover a role, by account and by literal name edge; callers confirm each candidate.
type patternIndex struct {
	byAccount  map[string]*nameIndex
	anyAccount nameIndex
}

// nameIndex keys patterns by the foldKey of the literal prefix or suffix every name they match carries.
type nameIndex struct {
	prefix, suffix         map[string][]*rolePattern
	prefixLens, suffixLens []int
	rest                   []*rolePattern
}

func (x *patternIndex) add(p *rolePattern) {
	accounts := p.accountKeys()
	if accounts == nil {
		x.anyAccount.add(p)
		return
	}
	if x.byAccount == nil {
		x.byAccount = make(map[string]*nameIndex)
	}
	for _, acct := range accounts {
		n := x.byAccount[acct]
		if n == nil {
			n = &nameIndex{}
			x.byAccount[acct] = n
		}
		n.add(p)
	}
}

// find calls f on every pattern that may cover r until f returns true, and reports whether it did.
func (x *patternIndex) find(r roleRef, f func(*rolePattern) bool) bool {
	var buf [maxRoleNameLen]byte
	name := foldName(buf[:0], r.name)
	if n := x.byAccount[r.account]; n != nil && n.find(name, f) {
		return true
	}
	return x.anyAccount.find(name, f)
}

func (n *nameIndex) add(p *rolePattern) {
	pre, suf := foldKey(p.namePrefix), foldKey(p.nameSuffix)
	switch {
	case pre != "" && len(p.namePrefix) >= len(p.nameSuffix):
		n.prefix, n.prefixLens = addEdge(n.prefix, n.prefixLens, pre, p)
	case suf != "":
		n.suffix, n.suffixLens = addEdge(n.suffix, n.suffixLens, suf, p)
	default:
		n.rest = append(n.rest, p)
	}
}

func addEdge(m map[string][]*rolePattern, lens []int, key string, p *rolePattern) (map[string][]*rolePattern, []int) {
	if m == nil {
		m = make(map[string][]*rolePattern)
	}
	m[key] = append(m[key], p)
	if i, found := slices.BinarySearch(lens, len(key)); !found {
		lens = slices.Insert(lens, i, len(key))
	}
	return m, lens
}

func (n *nameIndex) find(name []byte, f func(*rolePattern) bool) bool {
	for _, l := range n.prefixLens {
		if l > len(name) {
			break
		}
		if slices.ContainsFunc(n.prefix[string(name[:l])], f) {
			return true
		}
	}
	for _, l := range n.suffixLens {
		if l > len(name) {
			break
		}
		if slices.ContainsFunc(n.suffix[string(name[len(name)-l:])], f) {
			return true
		}
	}
	return slices.ContainsFunc(n.rest, f)
}

// foldName is foldKey for an ASCII role name: the smallest rune of each orbit is the upper-case letter.
func foldName(dst []byte, name string) []byte {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}
