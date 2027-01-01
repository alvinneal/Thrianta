package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The dashboard is a web page that this program serves to this computer only.
// The page has no data in it: it gets them from /api/data, and only with a
// token. These are the ways in, and what closes them:
//
//   - another computer: the server listens on 127.0.0.1.
//   - a website that is open in the browser: it cannot read answers without
//     CORS headers and has no token, and a name that it points at 127.0.0.1
//     has the wrong Host.
//   - another program or user here: it needs the token. The token is given out
//     once, for a key that is only in a file that the user alone can read.
//
// A person can change three things here: stop all agents, mark a problem as
// checked, and make the right of a tool stricter.

// The page, built from the folder web: see web/README.md.
//
//go:embed all:dashboard
var dashboardFiles embed.FS

const (
	openerFile    = "dashboard.html" // sends the browser to the page, with the key
	dashboardIdle = 15 * time.Minute // without a page that asks, the server ends
	pagePolicy    = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

type dashboardServer struct {
	host  string // the only right Host
	token string
	files http.Handler
	data  func() (body []byte, tag string, err error)
	login func()              // is called once
	pause func(on bool) error // stops all agents, or lets them go on
	check func(key string, on bool) error
	tool  func(name, right string) error
	// what MCP servers consist of. Only the desktop app asks this.
	servers func() ([]byte, error)

	change sync.Mutex

	mu   sync.Mutex
	key  string // empty after it was used
	last time.Time
}

func newDashboardServer(host string, data func() ([]byte, string, error)) *dashboardServer {
	sub, err := fs.Sub(dashboardFiles, "dashboard")
	if err != nil {
		panic(err) // the folder is in the program
	}
	return &dashboardServer{host: host, token: rand.Text() + rand.Text(), key: rand.Text() + rand.Text(), files: http.FileServerFS(sub), data: data, login: func() {}, last: time.Now()}
}

func (s *dashboardServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", pagePolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if r.Host != s.host {
		http.Error(w, "wrong address", http.StatusMisdirectedRequest)
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if site := r.Header.Get("Sec-Fetch-Site"); api && site != "" && site != "same-origin" {
		http.Error(w, "not from this page", http.StatusForbidden)
		return
	}
	switch {
	case r.URL.Path == "/api/login" && r.Method == http.MethodPost:
		s.serveLogin(w, r)
	case slices.Contains([]string{"/api/pause", "/api/check", "/api/tool"}, r.URL.Path) && r.Method == http.MethodPost:
		s.serveChange(w, r)
	case r.URL.Path == "/api/data" && r.Method == http.MethodGet:
		s.serveData(w, r)
	case !api && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.files.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// serveLogin gives the token for the key, once.
func (s *dashboardServer) serveLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Key string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		http.Error(w, "no key", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	ok := s.key != "" && same(in.Key, s.key)
	if ok {
		s.key = ""
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "wrong or used key", http.StatusUnauthorized)
		return
	}
	s.login()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"token": s.token})
}

func (s *dashboardServer) allowed(w http.ResponseWriter, r *http.Request) bool {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok = ok && same(t, s.token); !ok {
		http.Error(w, "no token", http.StatusUnauthorized)
	}
	return ok
}

func (s *dashboardServer) serveChange(w http.ResponseWriter, r *http.Request) {
	if !s.allowed(w, r) {
		return
	}
	err := s.edit(strings.TrimPrefix(r.URL.Path, "/api/"), http.MaxBytesReader(w, r.Body, 1024))
	if errors.Is(err, errEdit) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var errEdit = errors.New("on is true or false, and right is ask or block")

func (s *dashboardServer) edit(what string, body io.Reader) error {
	var in struct {
		On               *bool
		Key, Name, Right string
	}
	if json.NewDecoder(body).Decode(&in) != nil {
		return errEdit
	}
	s.change.Lock() // each one reads a file and writes it again
	defer s.change.Unlock()
	switch {
	case what == "pause" && in.On != nil:
		return s.pause(*in.On)
	case what == "check" && in.On != nil:
		return s.check(in.Key, *in.On)
	case what == "tool" && (in.Right == rightAsk || in.Right == rightBlock):
		return s.tool(in.Name, in.Right)
	}
	return errEdit
}

// serveApp does for the desktop app what the server does for the page. The app
// starts this program and asks through its standard input, so there is no address
// that another program could use. Each question is a line, and each answer two: a
// head, and the data if they are new.
func (s *dashboardServer) serveApp(in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		var q struct{ What, Tag string }
		var head struct {
			Tag   string `json:"tag"`
			Error string `json:"error"`
		}
		var body []byte
		err := json.Unmarshal(lines.Bytes(), &q)
		if err == nil && q.What == "data" {
			if body, head.Tag, err = s.data(); head.Tag == q.Tag {
				body = nil
			}
		} else if err == nil && q.What == "servers" && s.servers != nil {
			body, err = s.servers()
		} else if err == nil {
			err = s.edit(q.What, bytes.NewReader(lines.Bytes()))
		}
		if err != nil {
			head.Error = err.Error()
		}
		b, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "%s\n%s\n", b, body); err != nil {
			return err
		}
	}
	return lines.Err()
}

func (s *dashboardServer) serveData(w http.ResponseWriter, r *http.Request) {
	if !s.allowed(w, r) {
		return
	}
	s.mu.Lock()
	s.last = time.Now()
	s.mu.Unlock()
	body, tag, err := s.data()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("ETag", tag)
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

// dashboardData makes the data anew only when a file has changed, or an hour
// has passed: some problems depend on the time.
// ponytail: it reads the complete log each time; read on from the old end if
// logs become so large that this is slow.
func (a *App) dashboardData(dir string) func() ([]byte, string, error) {
	var (
		mu   sync.Mutex
		body []byte
		tag  string
	)
	return func() ([]byte, string, error) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		t := fmt.Sprintf(`"%d`, now.Unix()/3600)
		for _, f := range []string{actionsFile, pausedFile, checkFile, checkedFile, rightsFile, usedFile, toolsFile, filepath.Join("memory", "versions.jsonl"), "audit.jsonl", "thrianta.db", "thrianta.db-wal"} {
			if st, err := os.Stat(filepath.Join(dir, f)); err == nil {
				t += fmt.Sprintf("-%x-%x", st.Size(), st.ModTime().UnixNano())
			}
		}
		if st, err := os.Stat(a.claudeSettings()); err == nil {
			t += fmt.Sprintf("-%x-%x", st.Size(), st.ModTime().UnixNano())
		}
		t += `"`
		if t == tag {
			return body, tag, nil
		}
		p, err := a.dashboard(dir, now)
		if err != nil {
			return nil, "", err
		}
		b, err := json.Marshal(p)
		if err != nil {
			return nil, "", err
		}
		body, tag = b, t
		return body, tag, nil
	}
}

func (a *App) cmdDashboard(args []string) error {
	fs := a.flags("dashboard")
	app := fs.Bool("app", false, "answer the desktop app, which starts this")
	noOpen := fs.Bool("no-open", false, "print the address and do not open the browser")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"dashboard: no arguments expected"}
	}
	dir, err := a.openStoreOnly() // also when a log was changed: the page has to say so
	if err != nil {
		return err
	}
	data := a.dashboardData(dir)
	body, _, err := data()
	if err != nil {
		return err
	}
	if a.json {
		return a.printJSON(json.RawMessage(body))
	}
	s := newDashboardServer("", data)
	s.pause = func(on bool) error { return a.setPaused(on, "") }
	now := func() (*dashboard, error) {
		b, _, err := data()
		if err != nil {
			return nil, err
		}
		p := &dashboard{}
		return p, json.Unmarshal(b, p)
	}
	s.check = func(key string, on bool) error {
		p, err := now()
		if err != nil {
			return err
		}
		return a.setChecked(dir, p, key, on)
	}
	s.tool = func(name, right string) error {
		p, err := now()
		if err != nil {
			return err
		}
		return a.tighten(p, name, right)
	}
	if *app {
		s.servers = func() ([]byte, error) {
			l, err := a.servers()
			if err != nil {
				return nil, err
			}
			return json.Marshal(l)
		}
		in := a.In
		if in == nil {
			in = os.Stdin
		}
		return s.serveApp(in, a.Out)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	s.host = ln.Addr().String()
	// The key is after the "#", which browsers do not send. It goes through a
	// file, because every user can see the arguments of a program.
	address := "http://" + s.host + "/#key=" + s.key
	opener := filepath.Join(dir, openerFile)
	remove := func() { os.Remove(opener) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *noOpen {
		remove() // of an earlier run
		fmt.Fprintln(a.Out, "Dashboard:", address)
	} else {
		if err := writeOpener(opener, address); err != nil {
			return err
		}
		defer remove()
		s.login = remove
		if err := openFile(a.GOOS, opener); err != nil {
			fmt.Fprintln(a.Err, "The browser could not be opened, so open this file yourself:", opener)
		}
		fmt.Fprintln(a.Out, "The dashboard is open in your browser. Only this computer can reach it.")
	}
	fmt.Fprintln(a.Out, "Press Ctrl-C to stop. It also stops by itself 15 minutes after you close the page.")
	return s.run(ctx, ln)
}

func (s *dashboardServer) run(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for idle := false; !idle; {
			select {
			case <-ctx.Done():
				idle = true
			case <-t.C:
				s.mu.Lock()
				idle = time.Since(s.last) > dashboardIdle
				s.mu.Unlock()
			}
		}
		end, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(end) != nil {
			srv.Close()
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// writeOpener replaces the file in one step: CreateTemp makes it private, and
// the rename does not write through a link that somebody put there.
func writeOpener(file, address string) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".dashboard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprintf(f, "<!DOCTYPE html><meta charset=\"utf-8\"><title>Thrianta</title><meta http-equiv=\"refresh\" content=\"0;url=%s\"><p>Opening the dashboard.</p>\n", address)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

func openFile(goos, file string) error {
	c := exec.Command("xdg-open", file)
	switch goos {
	case "darwin":
		c = exec.Command("/usr/bin/open", file)
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", file)
	}
	return c.Start()
}
