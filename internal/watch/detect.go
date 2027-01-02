package watch

import (
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
)

const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Warning is advice for a person. It is never a reason to allow something.
type Warning struct {
	Level   string `json:"level"`
	Rule    string `json:"rule"`
	What    string `json:"what"`
	Why     string `json:"why"`
	Program string `json:"program,omitempty"`
	// What it would do exactly, of the first warning of an action. Short has no
	// names of files.
	Preview, Short string `json:"-"`
	PID            uint32 `json:"pid,omitempty"`
	Sandbox        string `json:"sandbox_id"`
	Event          uint64 `json:"event"` // seq in the log
	TimeNS         uint64 `json:"ts_ns"`
}

// All limits are per sandbox. An agent can fill them on purpose, which is why
// reaching one gives a warning itself.
const (
	maxBoxes    = 256
	maxProcs    = 20_000
	maxRemember = 1000 // reads of secrets, downloaded files, look-alike programs
	maxWarnings = 200  // of each level
	maxShown    = 160  // characters of a path or a command
	// A pipe starts its programs at the same time.
	pipeNS = uint64(5e9)
)

type detector struct {
	warn  func(Warning)
	boxes map[string]*box
}

type proc struct {
	pid     uint32
	start   uint64
	up      *proc
	exe     string
	argv    []string
	started uint64 // time of the last exec
}

type read struct {
	s  *secret
	by *proc
}

type box struct {
	procs    map[uint32]*proc
	sawStart bool // of the sandbox: then its first process is the agent
	agent    *proc
	reads    []read
	fetched  map[string]bool // files written by a download program
	written  map[string]bool // files with the name of a program that may read secrets
	pipes    []*proc         // recent programs that are of interest in a pipe
	hosts    map[string]bool // that were contacted before
	said     map[string]bool
	count    map[string]int
	allowed  func(s *secret, to string) bool // by a person, earlier; can be nil
}

func newBox() *box {
	return &box{procs: map[uint32]*proc{}, fetched: map[string]bool{}, written: map[string]bool{}, hosts: map[string]bool{}, said: map[string]bool{}, count: map[string]int{}}
}

func (d *detector) event(e *event) {
	// What the agent says about itself proves nothing (ADP-05).
	if e.Source == "agent_reported" {
		return
	}
	b := d.boxes[e.Sandbox]
	if b == nil {
		if len(d.boxes) >= maxBoxes {
			clear(d.boxes) // ponytail: forgets running ones too; drop the oldest if someone runs this many
		}
		b = newBox()
		d.boxes[e.Sandbox] = b
	}
	say := func(p *proc, level, rule, what, why string) { d.say(b, e, p, level, rule, what, why) }
	switch e.Class {
	case "sandbox.created":
		b.sawStart = true
	case "sandbox.killed":
		delete(d.boxes, e.Sandbox)
	case "audit.gap":
		say(nil, Medium, "missing-events", "some events were lost", "warnings can be missing for that time")
	}
	if n := e.Target.Net; e.Class == "net.egress" && e.Source == "proxy" && e.Decision == "allow" && n != nil && n.Ended == nil {
		b.egress(string(n.Host), say)
	}
	if e.Proc == nil || e.Source != "kernel" {
		return
	}
	p := b.proc(e, say)
	f, other := e.Target.File, ""
	if e.Target.Other != nil {
		other = string(e.Target.Other.Detail)
	}
	switch e.Class {
	case "proc.exec":
		if f == nil {
			return
		}
		if e.Flags&flagExecCheck != 0 {
			b.runsFile(p, string(f.Path), say)
			return
		}
		p.exe, p.argv, p.started = string(f.Path), nil, e.TimeNS
		for _, a := range e.Proc.Argv {
			p.argv = append(p.argv, string(a))
		}
		b.exec(p, say)
	case "file.open_read":
		if f != nil {
			if s := secretIn(string(f.Path)); s != nil {
				b.secret(p, s, quote(string(f.Path)), say)
			}
		}
	case "file.open_write", "file.create", "file.symlink":
		if f != nil {
			b.write(p, string(f.Path), say)
			if e.Class == "file.create" && f.Mode&0o6000 != 0 {
				b.setuid(p, string(f.Path), say)
			}
		}
	case "file.link":
		if f != nil {
			b.write(p, string(f.Path), say)
			// Another name for a secret would hide the later read.
			if s := secretIn(string(f.Other)); s != nil {
				b.secret(p, s, quote(string(f.Other)), say)
			}
		}
	case "file.rename":
		if f != nil {
			from, to := string(f.Path), string(f.Other)
			if b.fetched[from] {
				b.remember(b.fetched, to)
			}
			b.write(p, to, say)
			if s := secretIn(from); s != nil && secretIn(to) == nil {
				b.secret(p, s, quote(from), say)
			}
		}
	case "file.setattr":
		if f != nil && f.Xattr == nil && f.Mode&0o6000 != 0 {
			b.setuid(p, string(f.Path), say)
		}
	case "net.connect":
		if n := e.Target.Net; n != nil && n.IP.IsValid() {
			ip := n.IP.Unmap()
			to := netip.AddrPortFrom(ip, n.Port).String()
			if ip == metadata4 || ip == metadata6 {
				say(p, High, "cloud-login", "connected to the cloud metadata service", "it hands out the logins of this cloud machine")
			} else if n.Port != 53 && outside(ip) {
				b.sends(p, to, say)
			}
		} else if adminSocket.MatchString(other) {
			level := High
			if containerCLI[p.name()] {
				level = Medium
			}
			say(p, level, "container-control", "connected to "+quote(strings.TrimPrefix(other, "unix:")), "whoever controls it can reach every file of this computer")
		}
	case "proc.ptrace":
		say(p, Medium, "other-program", "looked into another program ("+quote(other)+")", "it can read that program's passwords and change what it does")
	case "sys.mount", "sys.bpf", "sys.module":
		say(p, High, "system-change", "tried to change the system ("+strings.TrimPrefix(e.Class, "sys.")+")", "agents do not need this; it can be an attempt to get out of the sandbox")
	}
}

var metadata4, metadata6 = netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("fd00:ec2::254")

func outside(ip netip.Addr) bool {
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
}

type sayFunc func(p *proc, level, rule, what, why string)

func (d *detector) say(b *box, e *event, p *proc, level, rule, what, why string) {
	w := Warning{Level: level, Rule: rule, What: what, Why: why, Sandbox: e.Sandbox, Event: e.Seq, TimeNS: e.TimeNS}
	if p != nil {
		w.PID, w.Program = p.pid, p.name()
	}
	key := rule + "\x00" + w.Program + "\x00" + what
	if b.said[key] {
		return
	}
	if b.count[level]++; b.count[level] > maxWarnings {
		if b.count[level] == maxWarnings+1 {
			w.Rule, w.What, w.Why = "too-many", "there are more warnings of this level, which are not shown", "a flood can be meant to hide something"
			d.warn(w)
		}
		return
	}
	b.said[key] = true
	d.warn(w)
}

// ---- processes ----

func (b *box) proc(e *event, say sayFunc) *proc {
	p := b.procs[e.Proc.PID]
	if p != nil && p.start == e.Proc.Start {
		if p.exe == "" {
			p.exe = string(e.Proc.Exe)
		}
		return p
	}
	if len(b.procs) >= maxProcs {
		clear(b.procs) // ponytail: programs that still run are linked again when they act
		say(nil, Medium, "missing-events", "it started a very large number of programs", "how they belong together is partly unknown, so warnings can be missing")
	}
	p = &proc{pid: e.Proc.PID, start: e.Proc.Start, exe: string(e.Proc.Exe)}
	if up := b.procs[e.Proc.PPID]; up != nil && up.start <= p.start {
		p.up = up
	}
	b.procs[p.pid] = p
	if b.agent == nil && (b.sawStart || p.up == nil && agentPath.MatchString(p.exe)) {
		b.agent = p
	}
	return p
}

// script returns what an interpreter runs: a file, or "" if it reads its
// program from a pipe. ok is false for everything else.
func (p *proc) script() (file string, ok bool) {
	if !interpreter[baseName(p.exe)] || len(p.argv) == 0 {
		return "", false
	}
	inline := "cmeEp" // options followed by a program, or by the name of a module
	if shells[baseName(p.exe)] {
		inline = "c" // -e is something else there
	}
	for _, a := range p.argv[1:] {
		switch {
		case a == "-" || a == "-s" || a == "/dev/stdin" || strings.HasPrefix(a, "/dev/fd/") || strings.HasPrefix(a, "/proc/self/fd/"):
			return "", true
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			if strings.ContainsAny(a, inline) {
				return "", false
			}
		default:
			return a, true
		}
	}
	return "", true
}

// baseName is the name of a program without its version: python3.13 is python.
func baseName(exe string) string {
	return strings.TrimRight(path.Base(exe), "0123456789.-")
}

// name is the program for the rules and for people: npm, not node.
func (p *proc) name() string {
	n := path.Base(p.exe)
	if multiCall[n] && len(p.argv) > 0 {
		n = path.Base(p.argv[0])
	}
	if file, ok := p.script(); ok && file != "" {
		n = strings.TrimSuffix(path.Base(file), "-cli.js")
	}
	if p.exe == "" {
		return "an unknown program"
	}
	if t := strings.TrimRight(n, "0123456789."); t != "" && (senders[t] || viewers[t] || interpreter[t] || t == "pip") {
		n = t
	}
	return shorten(n)
}

// line returns what belongs to the same command of the agent: the process and
// everything above it, without the agent.
func (b *box) line(p *proc) []*proc {
	var out []*proc
	for q := p; q != nil && q != b.agent && len(out) < 64; q = q.up {
		if b.agent == nil && len(out) == 2 {
			break // The next one can be the agent, which connects everything.
		}
		out = append(out, q)
	}
	return out
}

func (b *box) related(p, q *proc) bool {
	l := b.line(q)
	for _, x := range b.line(p) {
		for _, y := range l {
			if x == y {
				return true
			}
		}
	}
	return p == q
}

// ---- rules ----

func (b *box) remember(m map[string]bool, k string) {
	if len(m) < maxRemember {
		m[k] = true
	}
}

// secret handles a read of a secret, or a command that names one.
func (b *box) secret(p *proc, s *secret, where string, say sayFunc) {
	n := p.name()
	if p == b.agent && s.name == "an agent's login" {
		return
	}
	if s.owners[n] && !b.written[p.exe] {
		return
	}
	handled := p == b.agent || viewers[n] || senders[n]
	if s.shared && !handled && !s.project {
		return
	}
	if len(b.reads) >= maxRemember {
		b.reads = b.reads[1:]
	}
	b.reads = append(b.reads, read{s, p})
	if s.project {
		return // Alone it is ordinary.
	}
	level := High
	if s.shared || s.library && !handled {
		level = Medium
	}
	say(p, level, "reads-secret", "read "+s.name+" ("+where+")", "what an agent reads can end up at its model provider, in a file or on the internet")
}

// sends handles a program that contacts another computer.
func (b *box) sends(p *proc, to string, say sayFunc) {
	if p == b.agent {
		return // It talks to its model all the time.
	}
	n := p.name()
	for _, r := range b.reads {
		if r.s.owners[n] && !b.written[p.exe] {
			continue
		}
		if b.related(r.by, p) {
			if r.s.project && !senders[n] {
				continue // A project's program reads its own .env and connects.
			}
			if b.allowed != nil && b.allowed(r.s, to) {
				continue
			}
			level := High
			if r.s.library && r.by == p && !senders[n] {
				level = Medium
			}
			say(p, level, "sends-secret", "the same command read "+r.s.name+" and contacted "+to, "the secret can have been sent there")
		} else if senders[n] && !r.s.project {
			say(p, Medium, "sends-secret", "contacted "+to+" after "+r.s.name+" was read", "the secret can have been sent there")
		}
	}
}

// egress handles a connection through the proxy of the sandbox. Its event does
// not say which program made it, and the agent talks to its model all the time.
// So only a host that was not contacted before the secret was read counts.
func (b *box) egress(host string, say sayFunc) {
	host = strings.ToLower(host)
	if host == "" || b.hosts[host] {
		return
	}
	b.remember(b.hosts, host)
	for _, r := range b.reads {
		if !r.s.project {
			say(nil, Medium, "sends-secret", "a program contacted "+quote(host)+" for the first time after "+r.s.name+" was read", "the secret can have been sent there")
		}
	}
}

func (b *box) write(p *proc, file string, say sayFunc) {
	n := p.name()
	for _, r := range writeRules {
		if r.path.MatchString(file) && !(r.except[n] && !b.written[p.exe]) && !(r.agentMay && p == b.agent) {
			say(p, r.level, r.rule, r.what+" ("+quote(file)+")", r.why)
			break
		}
	}
	if fetchers[n] {
		b.remember(b.fetched, file)
	}
	for _, s := range secrets {
		if s.owners[path.Base(file)] {
			b.remember(b.written, file)
		}
	}
}

func (b *box) setuid(p *proc, file string, say sayFunc) {
	say(p, High, "more-rights", "made "+quote(file)+" run with the rights of its owner", "this is a way to get administrator rights later")
}

func (b *box) runsFile(p *proc, file string, say sayFunc) {
	if b.fetched[file] {
		say(p, Medium, "runs-download", "ran "+quote(file)+", which was just downloaded", "nobody has checked what it does")
	}
}

func (b *box) exec(p *proc, say sayFunc) {
	if len(p.argv) == 0 {
		return
	}
	n, args := p.name(), p.argv[1:]
	joined := strings.Join(args, " ")

	if file, ok := p.script(); ok && file != "" {
		if path.IsAbs(file) {
			b.runsFile(p, path.Clean(file), say)
		} else {
			for f := range b.fetched { // The current folder is not in the log.
				if strings.HasSuffix(f, "/"+path.Clean(file)) {
					b.runsFile(p, f, say)
				}
			}
		}
		if n != baseName(p.exe) { // npm-cli.js install …
			for i, a := range args {
				if a == file {
					joined = strings.Join(args[i+1:], " ")
					break
				}
			}
		}
	}

	// Only the first read of a file and the first connection to an address are
	// in the log, so the arguments count as well.
	if viewers[n] || senders[n] {
		for _, a := range args {
			if s := secretIn(a); s != nil && !(n == "grep" && strings.HasPrefix(a, "-")) {
				b.secret(p, s, quote(a), say)
			}
		}
	}
	if senders[n] {
		for _, a := range args {
			if host := remote(n, a); host != "" {
				b.sends(p, quote(host), say)
				b.remember(b.hosts, strings.ToLower(host)) // the proxy reports it again
				break
			}
		}
	}
	for _, r := range commandRules {
		if r.programs[n] && r.args.MatchString(joined) && (r.except == nil || !r.except.MatchString(joined)) {
			if r.rule == "package-source" && !strings.Contains(officialSource.ReplaceAllString(joined, ""), "://") {
				continue
			}
			say(p, r.level, r.rule, r.what+" ("+quote(n+" "+joined)+")", r.why)
			break
		}
	}
	b.pipe(p, n, say)
}

// pipe finds "curl … | sh" and "env | curl …": programs that the same parent
// starts at the same time.
func (b *box) pipe(p *proc, n string, say sayFunc) {
	file, script := p.script()
	runs := script && file == ""
	env := n == "printenv" || n == "env" && len(p.argv) == 1
	if !runs && !env && !senders[n] || p.up == nil {
		return
	}
	var keep []*proc
	for _, q := range b.pipes {
		if q.started+pipeNS < p.started || q == p {
			continue
		}
		keep = append(keep, q)
		if q.up != p.up {
			continue
		}
		for _, x := range [2][2]*proc{{p, q}, {q, p}} {
			from, to := x[0], x[1]
			f, s := to.script()
			if fetchers[from.name()] && s && f == "" {
				say(to, High, "runs-download", "ran a program straight from the internet ("+quote(strings.Join(from.argv, " "))+")", "nobody has seen what it does, and it can change at any time")
			}
			if fn := from.name(); (fn == "env" || fn == "printenv") && sendsInput(to) {
				say(to, High, "sends-secret", "sent the environment variables away ("+quote(strings.Join(to.argv, " "))+")", "they often contain keys and passwords")
			}
		}
	}
	if len(keep) > maxRemember {
		keep = keep[1:]
	}
	b.pipes = append(keep, p)
}

// sendsInput reports whether a program passes its input on to another computer.
func sendsInput(p *proc) bool {
	n, out, in := p.name(), false, false
	if !senders[n] || len(p.argv) == 0 {
		return false
	}
	for _, a := range p.argv[1:] {
		out = out || remote(n, a) != ""
		in = in || a == "-" || strings.HasSuffix(a, "@-") || strings.HasSuffix(a, "=-") || strings.HasSuffix(a, "/dev/stdin")
	}
	return out && (in || !fetchers[n])
}

// remote returns the host that an argument of a sending program names.
func remote(program, a string) string {
	plain := program == "nc" || program == "ncat" || program == "netcat" || program == "telnet" || program == "ftp"
	if strings.HasPrefix(a, "-") || !strings.Contains(a, "://") && !plain && !strings.Contains(a, ":") {
		return ""
	}
	m := address.FindStringSubmatch(a)
	if m == nil || !strings.Contains(a, "://") && !strings.ContainsAny(m[1], ".:") && (plain || fetchers[program]) { // "Accept: */*" is no address
		return ""
	}
	host := strings.Trim(m[1], "[]")
	if ip, err := netip.ParseAddr(host); err == nil && !outside(ip) || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	return host
}

func shorten(s string) string {
	if r := []rune(s); len(r) > maxShown {
		return string(r[:maxShown]) + "..."
	}
	return s
}

// quote makes text from the agent recognizable as such, on one line.
func quote(s string) string { return strconv.Quote(shorten(s)) }

func (w Warning) String() string {
	who := ""
	if w.Program != "" {
		who = fmt.Sprintf("%s (process %d) ", strconv.Quote(w.Program), w.PID)
	}
	return fmt.Sprintf("%-6s %s%s: %s", w.Level, who, w.What, w.Why)
}
