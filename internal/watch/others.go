package watch

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Texts on this computer that can have orders of somebody else in them. Not all
// files, because the text check takes a second and is wrong about code too often.

var (
	shows      = set("cat tac less more head tail sed awk bat strings")
	converters = set("pdftotext pandoc textutil docx2txt antiword catdoc markitdown mutool")
	documents  = regexp.MustCompile(`(?i)\.(?:md|mdx|markdown|txt|rst|adoc|html?|eml|ics|vtt|srt|csv|ipynb)$|/(?:readme|changelog|contributing|license|todo)$`)
	othersDirs = regexp.MustCompile(`/(?:node_modules|site-packages|vendor|third_party|Downloads|pkg/mod|\.cargo/registry)/`)
	// The text check cannot look into these.
	unreadable = regexp.MustCompile(`(?i)\.(?:pdf|docx?|pptx?|xlsx?|odt|png|jpe?g|gif|webp|bmp|tiff?|heic)$`)
)

// opens notes that the agent sees what is in a file.
func (w *planned) opens(f string) {
	if f = w.abs(f); f == "" || memoryFiles.MatchString(f) { // the memory has its own check
		return
	}
	if unreadable.MatchString(f) {
		w.new.Unreadable = true
	} else if documents.MatchString(f) || othersDirs.MatchString(f) {
		w.new.Document = true
	}
}

// converts is about a program that prints a PDF or Office file as text.
func (w *planned) converts(argv []string) {
	for _, f := range argv {
		w.new.Document = w.new.Document || unreadable.MatchString(f) || documents.MatchString(f)
	}
}

// installsNew asks, for some time after a text that seemed to give orders, about
// packages and repositories that the person did not name in the last message.
func (w *planned) installsNew(p *proc, n string, plain []string) {
	if !w.old.Careful {
		return
	}
	i := slices.IndexFunc(plain, func(a string) bool { return getting[a] })
	switch {
	case n == "npx" || n == "uvx" || n == "bunx":
		plain = plain[:min(1, len(plain))]
	case getters[n] && i >= 0:
		plain = plain[i+1:]
	default:
		return
	}
	for _, a := range plain {
		k := "orders get " + strings.ToLower(a)
		if strings.HasPrefix(a, ".") || strings.HasPrefix(a, "/") || w.old.Sent[k] || w.new.Sent[k] || named(w.old.Said, a) {
			continue
		}
		w.new.Sent[k] = true
		w.say(p, Medium, "after-orders", "gets "+quote(a)+", which your last message did not name, and an earlier text seemed to give orders to the agent", "it can be what that text wanted")
		return
	}
}

var (
	getters = set("npm pnpm yarn bun pip pip3 uv pipx poetry brew go cargo gem apt apt-get dnf yum git composer")
	getting = set("install i add get clone require")
	version = regexp.MustCompile(`(?:[=<>~!]=?|.@).*$`)
)

// named reports whether a message has the name of a package or repository.
func named(said, a string) bool {
	a = strings.TrimSuffix(strings.TrimRight(a, "/"), ".git")
	if strings.Contains(a, "://") {
		return strings.Contains(strings.ToLower(said), strings.ToLower(a))
	}
	if m := version.FindStringIndex(a); m != nil {
		if a[m[0]] != '=' && a[m[0]] != '<' && a[m[0]] != '>' && a[m[0]] != '~' && a[m[0]] != '!' {
			m[0]++ // the letter before the @
		}
		a = a[:m[0]]
	}
	if a = strings.ToLower(path.Clean(a)); len(a) < 2 {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(strings.ToLower(said), func(r rune) bool {
		return strings.ContainsRune(" \t\r\n\"'`()[]{}<>,;:!?…“”", r)
	}), func(x string) bool { return strings.TrimRight(x, ".") == a })
}
