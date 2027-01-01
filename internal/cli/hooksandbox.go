package cli

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// Where the sandbox takes reports about tool calls. Only there inside of one.
// Changed by a test.
var intentSocket = "/run/thrianta/intent.sock"

// Together with answerWithin, shorter than the time that the agents wait.
const reportWithin = 700 * time.Millisecond

// tellSandbox puts an action also into the signed log of the sandbox, which the
// agent cannot change. If that fails, the person is told, and nothing is stopped.
func tellSandbox(e contracts.Event) (note string) {
	if st, err := os.Lstat(intentSocket); errors.Is(err, fs.ErrNotExist) || err == nil && st.Mode().Type() != fs.ModeSocket {
		return ""
	}
	id := e.ID
	if id == "" {
		id = "-"
	}
	if len(id) > 128 || printable(id) != id {
		id = fmt.Sprintf("%.16x", sha256.Sum256([]byte(id)))
	}
	end := func(status string) any {
		return map[string]string{"type": "tool_call_end", "tool_call_id": id, "status": status}
	}
	var say []any
	switch e.Action {
	case actionPlan:
		tool, what, _ := strings.Cut(e.Resource, ": ")
		if tool = printable(tool); tool == "" {
			tool = "unknown"
		}
		say = append(say, map[string]string{"type": "tool_call_start", "tool_call_id": id, "tool": tool[:min(len(tool), 128)], "args_summary": what})
		if e.Decision == contracts.DecisionDeny {
			say = append(say, end("refused"))
		}
	case actionRan:
		say = append(say, end("ok"))
	case actionFailed:
		say = append(say, end("failed"))
	default:
		return ""
	}
	if err := report(say); err != nil {
		return "Thrianta could not report this action to the log of the sandbox: " + err.Error()
	}
	return ""
}

func report(say []any) error {
	c, err := net.DialTimeout("unix", intentSocket, reportWithin)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(reportWithin))
	w := json.NewEncoder(c)
	w.SetEscapeHTML(false)
	for _, m := range say {
		if err := w.Encode(m); err != nil {
			return err
		}
		var answer [3]byte
		if _, err := io.ReadFull(c, answer[:]); err != nil || string(answer[:]) != "ok\n" {
			return errors.Join(errors.New("it was not accepted"), err)
		}
	}
	return nil
}

// printable replaces what is not a visible ASCII character.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
}
