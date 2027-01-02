package sbom

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// This file looks whether the name of a package imitates a well-known one.

// Names that are much used, each looked up in its registry. A "!" marks those
// that are worth imitating; the others are here so that they are not taken
// for an imitation. A name that is missing is not protected.
var (
	//go:embed known/npm.txt
	knownNpm string
	//go:embed known/pypi.txt
	knownPyPI string
)

type nameList struct {
	known  map[string]bool   // names, and scopes of npm
	plain  map[string]string // without separators -> name worth imitating
	edits  map[int][]string  // names worth imitating, by length
	scopes map[int][]string  // the same for scopes
}

func newNameList(text string) *nameList {
	l := &nameList{map[string]bool{}, map[string]string{}, map[int][]string{}, map[int][]string{}}
	for _, line := range strings.Fields(text) {
		n, target := strings.CutPrefix(line, "!")
		l.known[n] = true
		scope, own, scoped := strings.Cut(n, "/")
		first := scoped && target && !slices.Contains(l.scopes[len(scope)], scope)
		if scoped {
			l.known[scope] = true
		}
		if !target {
			continue
		}
		if l.plain[plainName(n)] == "" || !scoped {
			l.plain[plainName(n)] = n
		}
		switch {
		case !scoped:
			l.edits[len(n)] = append(l.edits[len(n)], n)
		case first:
			l.scopes[len(scope)] = append(l.scopes[len(scope)], scope)
		}
		// "postmark-mcp" posed as "@activecampaign/postmark-mcp".
		if p := plainName(own); strings.Contains(own, "mcp") && len(own) >= 7 && l.plain[p] == "" {
			l.plain[p] = n
		}
	}
	return l
}

var knownNames = map[string]func() *nameList{
	"npm":  sync.OnceValue(func() *nameList { return newNameList(knownNpm) }),
	"pypi": sync.OnceValue(func() *nameList { return newNameList(knownPyPI) }),
}

var separators = strings.NewReplacer("-", "", "_", "", ".", "", "@", "", "/", "", "~", "")

func plainName(n string) string { return separators.Replace(strings.ToLower(n)) }

// lookalike returns the well-known name that this one could be taken for, or "".
func lookalike(typ, name string) string {
	if knownNames[typ] == nil || name == "" {
		return ""
	}
	l := knownNames[typ]()
	if typ == "pypi" {
		name = normPy(name)
	}
	if l.known[name] {
		return ""
	}
	near, what := l.edits, name
	if scope, _, ok := strings.Cut(name, "/"); ok {
		// Only its owner can publish in a scope, so the scope is what counts.
		if l.known[scope] {
			return ""
		}
		near, what = l.scopes, scope
	} else if k := l.plain[plainName(name)]; k != "" {
		return k
	}
	what = strings.ToLower(what)
	for n := len(what) - 1; n <= len(what)+1; n++ {
		if n < 6 { // short names are alike by chance
			continue
		}
		for _, k := range near[n] {
			if oneEdit(what, k) {
				return k
			}
		}
	}
	// A scope that is written with other separators.
	for _, l := range near {
		for _, k := range l {
			if what[0] == '@' && plainName(k) == plainName(what) {
				return k
			}
		}
	}
	return ""
}

// Lookalike returns the well-known package that this one could be taken for.
func Lookalike(p *Package) string { return lookalike(p.Type, p.Name) }

// WellKnown reports whether the name is one that is much used.
func WellKnown(p *Package) bool {
	name := p.Name
	if p.Type == "pypi" {
		name = normPy(name)
	}
	return knownNames[p.Type] != nil && knownNames[p.Type]().known[name]
}

// oneEdit reports whether a becomes b by adding, removing or changing one
// character, or by swapping two neighbours.
func oneEdit(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	if i == len(a) || a[i+1:] == b[i+1:] {
		return true
	}
	return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
