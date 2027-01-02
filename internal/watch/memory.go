package watch

import (
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Memory is what earlier actions of an agent did, as far as it changes how later
// ones are judged. It has names of files and hosts, and no contents.
type Memory struct {
	Fetched map[string]bool `json:"fetched,omitempty"` // downloaded files that nobody has checked
	Known   map[string]bool `json:"known,omitempty"`   // not to ask about again: a person let it run, or the agent wrote it anew
	Secrets map[string]bool `json:"secrets,omitempty"` // names of secrets that were read
	Sent    map[string]bool `json:"sent,omitempty"`    // hosts a person allowed after a secret was read
	// What the action returns was written by somebody else: a web page, or a
	// downloaded file. Of a session: one of its actions did.
	Outside bool `json:"outside,omitempty"`
	// It shows a document or a file of others on this computer, or one that the
	// text check cannot look into.
	Document   bool `json:"document,omitempty"`
	Unreadable bool `json:"unreadable,omitempty"`
	// The start of the last message of the person, without secrets.
	Said string `json:"said,omitempty"`
	// When one of these texts seemed to give orders to the agent (Unix time).
	Warned int64 `json:"warned_at,omitempty"`
	// That was not long ago, so there are more questions.
	Careful bool `json:"-"`
	// The packages that the action downloads. The caller looks them up.
	Gets []Get `json:"-"`
}

func (m Memory) Empty() bool {
	return !m.Outside && !m.Document && !m.Unreadable && len(m.Fetched)+len(m.Known)+len(m.Secrets)+len(m.Sent) == 0
}

// Add puts in what an action does. Before it is known that the action ran, only
// its downloads count: they are the part that is safe to assume.
func (m *Memory) Add(x Memory, ran bool) {
	if ran {
		for f := range x.Known {
			delete(m.Fetched, f)
		}
		join(&m.Known, x.Known)
		join(&m.Secrets, x.Secrets)
		join(&m.Sent, x.Sent)
		if x.Said != "" {
			m.Said = x.Said
		}
		m.Outside, m.Warned = m.Outside || x.Outside, max(m.Warned, x.Warned)
	}
	join(&m.Fetched, x.Fetched)
}

func join(to *map[string]bool, from map[string]bool) {
	if *to == nil {
		*to = map[string]bool{}
	}
	maps.Copy(*to, from)
}

// fileKey is the same for all names of a file: through a linked folder, and in
// upper or lower case, which macOS and Windows do not tell apart.
func fileKey(f string) string {
	dir, base := path.Split(f)
	if to, err := filepath.EvalSymlinks(dir); err == nil {
		f = slashes(to) + "/" + base
	}
	return strings.ToLower(path.Clean(f))
}

// downloaded returns the key of a file if it, or what it is a link to, was
// downloaded and not checked.
func (w *planned) downloaded(f string) (key string, now, ok bool) {
	if len(w.old.Fetched)+len(w.new.Fetched) == 0 || f == "" {
		return "", false, false
	}
	f = w.abs(f)
	keys := []string{fileKey(f)}
	if to, err := filepath.EvalSymlinks(f); err == nil {
		keys = append(keys, strings.ToLower(slashes(to)))
	}
	for _, k := range keys {
		if w.new.Fetched[k] || w.old.Fetched[k] && !w.new.Known[k] {
			return k, w.new.Fetched[k], true
		}
	}
	return "", false, false
}

func (w *planned) fetched(f string) {
	if f = w.abs(f); !strings.HasPrefix(f, "/dev/") {
		k := fileKey(f)
		w.new.Fetched[k] = true
		delete(w.new.Known, k)
	}
}

// runs is about a file that is started, given to an interpreter or installed.
func (w *planned) runs(p *proc, f string) {
	k, now, ok := w.downloaded(f)
	if !ok {
		return
	}
	when := "which was downloaded in an earlier step"
	if now {
		when = "which was just downloaded"
	}
	w.say(p, Medium, "runs-download", "ran "+quote(w.abs(f))+", "+when, "nobody has checked what it does")
	delete(w.new.Fetched, k)
	w.new.Known[k] = true
}

// Programs that install the files in their arguments.
var installers = set("dpkg rpm apt apt-get dnf yum installer pip npm pnpm yarn")

var (
	outputRE   = regexp.MustCompile(`^(?:-[a-zA-Z]*o|--output)$`)
	outputWget = regexp.MustCompile(`^(?:-[a-zA-Z]*O|--output-document)$`)
	// Options of curl whose value can look like an address.
	valueRE = regexp.MustCompile(`^(?:-[a-zA-Z]*[oHdXuAbceFTwmxyYzECKrtUQP]|--.*)$`)
	bareRE  = regexp.MustCompile(`^(?:[^/@ ]*@)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::[0-9]+)?(?:[/?#].*)?$`)
	dataRE  = regexp.MustCompile(`^(?:-[a-zA-Z]*[dFT]|--(?:data|form|json|upload-file|url-query)|-X ?P)`)
)

// addresses writes "curl example.com" as "curl http://example.com", which is
// what it means, so that the rules see the address.
func addresses(p *proc, n string) {
	if !fetchers[n] && n != "http" && n != "https" {
		return
	}
	for i, a := range p.argv {
		if i > 0 && !valueRE.MatchString(p.argv[i-1]) && bareRE.MatchString(a) {
			p.argv[i] = "http://" + a
		}
	}
}

// saved returns the files that curl or wget writes.
func saved(n string, argv []string) []string {
	var named, urls []string
	dir, output, own := "", outputRE, n == "wget"
	if n == "wget" {
		output = outputWget
	}
	for i, a := range argv[1:] {
		prev := argv[i]
		_, value, _ := strings.Cut(a, "=")
		switch {
		case output.MatchString(prev):
			named = append(named, a)
		case strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "--output-document="):
			named = append(named, value)
		case prev == "--output-dir" || n == "wget" && (prev == "-P" || prev == "--directory-prefix"):
			dir = a + "/"
		case strings.Contains(a, "://"):
			u, _, _ := strings.Cut(a, "?")
			urls = append(urls, path.Base(u))
		case n == "curl" && (strings.HasPrefix(a, "--remote-name") || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "O")):
			own = true
		}
	}
	if own && !(n == "wget" && len(named) > 0) {
		named = append(named, urls...)
	}
	var out []string
	for _, f := range named {
		if f == "-" {
			continue
		}
		if !isAbs(f) {
			f = dir + f
		}
		out = append(out, f)
	}
	return out
}

// sendsLater is about a program that contacts another computer after an earlier
// action read a secret. A person is asked once for each host, and again if data
// goes to a host that was only read from.
func (w *planned) sendsLater(p *proc, host string, data bool) {
	n := p.name()
	if k := "orders " + strings.ToLower(host); w.old.Careful && !w.old.Sent[k] && !w.new.Sent[k] {
		w.new.Sent[k] = true
		w.say(p, Medium, "after-orders", "contacted "+quote(host)+", and an earlier text seemed to give orders to the agent", "it can be what that text wanted")
	}
	for _, name := range slices.Sorted(maps.Keys(w.old.Secrets)) {
		i := slices.IndexFunc(secrets, func(s secret) bool { return s.name == name })
		if i < 0 || secrets[i].owners[n] || secrets[i].project && !data ||
			slices.ContainsFunc(w.b.reads, func(r read) bool { return r.s == &secrets[i] }) {
			continue
		}
		k := name + " " + strings.ToLower(host)
		if w.old.Sent[k+" data"] || !data && w.old.Sent[k] {
			continue
		}
		if data {
			k += " data"
		}
		w.new.Sent[k] = true
		w.say(p, Medium, "sends-secret", "contacted "+quote(host)+", and an earlier step read "+name, "the secret can have been sent there")
	}
}

// allowed is about one command that reads a secret and sends. The keys of a
// project are there to be used, so one question for each host is enough.
func (w *planned) allowed(s *secret, to string) bool {
	k := s.name + " " + strings.ToLower(strings.Trim(to, `"`)) + " data"
	w.new.Sent[k] = true
	return s.project && w.old.Sent[k]
}

// contacts finds the computers in the arguments of a program that sends.
func (w *planned) contacts(p *proc) {
	n := p.name()
	if len(w.old.Secrets) == 0 && !w.old.Careful || !senders[n] {
		return
	}
	data := !fetchers[n]
	for i, a := range p.argv[1:] {
		data = data || n == "curl" && (dataRE.MatchString(a) || p.argv[i] == "-X" && strings.HasPrefix(a, "P")) ||
			strings.HasPrefix(a, "--post-") || strings.HasPrefix(a, "--body-") || strings.Contains(a, "://") && strings.Contains(a, "?")
	}
	for _, a := range p.argv[1:] {
		if host := remote(n, a); host != "" {
			w.sendsLater(p, host, data)
		}
	}
}

// protects is about a file that is deleted or moved away.
func (w *planned) protects(p *proc, f string) {
	f = w.abs(f)
	if safetyFiles.MatchString(f+"/") || memoryFiles.MatchString(f+"/") {
		w.b.write(p, f+"/", w.say)
	}
}
