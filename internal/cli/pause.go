package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
)

// A person who finds something suspicious stops all agents at once: while this
// file is there, the hook refuses every action.
const pausedFile = "paused"

type pause struct {
	Time time.Time `json:"time"`
	Why  string    `json:"why,omitempty"`
}

// paused returns nil if the agents may work. A file that cannot be read counts.
func (a *App) paused() *pause {
	d, err := a.hookDir()
	if err != nil {
		return nil // without a data dir nobody can have stopped them
	}
	file := filepath.Join(d, pausedFile)
	st, err := os.Lstat(file)
	if err != nil {
		return nil // also if the data dir is broken: then the hook asks about everything
	}
	p := &pause{Time: st.ModTime()}
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, p)
	}
	return p
}

func (a *App) setPaused(on bool, why string) error {
	d, err := a.hookDir()
	if err != nil {
		return err
	}
	if err := secureDataDir(d); err != nil {
		return err
	}
	for _, k := range keysIn(why) {
		why = strings.ReplaceAll(why, k, redact.Marker)
	}
	why = oneLine(why, 200)
	file := filepath.Join(d, pausedFile)
	what := "Resume agents"
	if on {
		what = "Stop agents"
		if a.paused() != nil {
			return nil
		}
		b, err := json.Marshal(pause{time.Now().UTC(), why})
		if err != nil {
			return err
		}
		if err := replaceFile(file, b); err != nil {
			return err
		}
	} else if a.paused() == nil {
		return nil
	} else if err := a.mayResume(); err != nil {
		return err
	} else if err := os.Remove(file); err != nil {
		return err
	}
	if note := a.record(contracts.Event{Actor: byYou + ":-", Action: actionRan, Resource: strings.TrimSuffix(what+": "+why, ": "), Decision: contracts.DecisionNone}); note != "" {
		fmt.Fprintln(a.Err, note)
	}
	return nil
}

func (a *App) cmdPause(name string, args []string) error {
	fs := a.flags(name)
	why := fs.String("why", "", "what looked suspicious")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || name == "resume" && *why != "" {
		return usageError{name + ": no arguments expected"}
	}
	if err := a.setPaused(name == "pause", *why); err != nil {
		return err
	}
	if a.json {
		return a.printJSON(map[string]bool{"paused": name == "pause"})
	}
	if name == "resume" {
		fmt.Fprintln(a.Out, "The agents may go on.")
		return nil
	}
	fmt.Fprintln(a.Out, `All agents that use the hook are stopped: each new action is refused.
A command that runs already goes on until it ends.

What they did last:  thrianta actions --all, or: thrianta dashboard
To let them go on:   thrianta resume`)
	return nil
}
