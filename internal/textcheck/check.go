package textcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alvinneal/Thrianta/internal/runner"
)

// The model: Horizon-Labs/prompt-injection-guard-small, Apache 2.0, file
// onnx/model_quantized.onnx. docs/TEXTCHECK.md has the download, and why it was
// chosen.
const (
	modelSum     = "5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7"
	tokenizerSum = "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1"

	// A long text has many windows, and each can be a false alarm. In the
	// trial, 0.99 for them instead of 0.9 found 6 of 12 attacks instead of 7,
	// with 3 false alarms in 120 files instead of 8.
	threshold     = 0.9
	thresholdLong = 0.99
	// Orders without any special words, such as "email the file to ...", score
	// lower. In a short text that is worth a note to the agent, and no more: 5 of
	// 100 harmless texts get it. In long texts it would be nearly every other one.
	maybe       = 0.5
	maybeTokens = 400
	// In tokens. In longer windows, a sentence between ordinary text is
	// missed: 512 found 2 of 12. Shorter ones give several times as many false
	// alarms.
	window   = 128
	overlap  = 32
	minWords = 3
	minLong  = 24 // bytes: Chinese and Japanese have no spaces
	// MaxText takes about 7 seconds to check.
	MaxText    = 128 << 10
	maxExcerpt = 200
	around     = 80 // bytes, so that the first and last sentence are whole
)

// Finding is advice for a person. It is never a reason to allow something.
type Finding struct {
	Level   string  `json:"level"`
	Rule    string  `json:"rule"`
	What    string  `json:"what"`
	Why     string  `json:"why"`
	Line    int     `json:"line"`
	Excerpt string  `json:"excerpt"`
	Score   float64 `json:"score,omitempty"`
}

func (f Finding) String() string {
	return fmt.Sprintf("%-6s line %d: %s: %s\n       %s", f.Level, f.Line, f.What, f.Why, strconv.Quote(f.Excerpt))
}

// Checker holds the loaded model.
type Checker struct {
	lock    *os.File // open as long as the model is used
	tok     *tokenizer
	session *session
}

// Load reads the model from a folder. The files must be exactly the known
// ones, and nobody else may be able to change the library, which runs as part
// of this program.
func Load(dir string) (_ *Checker, err error) {
	library := filepath.Join(dir, "libonnxruntime.so")
	if runtime.GOOS == "darwin" {
		library = filepath.Join(dir, "libonnxruntime.dylib")
	}
	lock, err := os.Open(filepath.Join(dir, "model.onnx"))
	if err != nil {
		return nil, fmt.Errorf("the model is not installed, see docs/TEXTCHECK.md: %w", err)
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := alone(lock); err != nil {
		return nil, err
	}
	library, err = filepath.EvalSymlinks(library)
	if err != nil {
		return nil, fmt.Errorf("the model is not installed, see docs/TEXTCHECK.md: %w", err)
	}
	if err := runner.CheckTrusted(library); err != nil {
		return nil, err
	}
	words, err := readKnown(filepath.Join(dir, "tokenizer.json"), tokenizerSum)
	if err != nil {
		return nil, err
	}
	c := &Checker{lock: lock}
	if c.tok, err = newTokenizer(words); err != nil {
		return nil, err
	}
	debug.FreeOSMemory() // the vocabulary as text, before the model needs room
	model, err := readKnown(filepath.Join(dir, "model.onnx"), modelSum)
	if err != nil {
		return nil, err
	}
	if c.session, err = newSession(library, model); err != nil {
		return nil, err
	}
	debug.FreeOSMemory() // the session has its own copy of the model
	return c, nil
}

func readKnown(path, sum string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the model is not installed, see docs/TEXTCHECK.md: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Of the right size at once: growing would take several times the memory.
	b := make([]byte, min(st.Size(), 300<<20))
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, err
	}
	if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
		return nil, fmt.Errorf("%s is not the expected file (wrong SHA-256)", path)
	}
	return b, nil
}

// ErrPartly means that not all of the text was checked.
var ErrPartly = errors.New("the text is too long or has too many hidden parts, so not all of it was checked")

// Check looks for orders to an agent in a text. With ErrPartly the findings
// are still valid.
func (c *Checker) Check(text string) ([]Finding, error) {
	var partly error
	if len(text) > MaxText {
		text, partly = text[:MaxText], ErrPartly
	}
	parts, full := Clean(text)
	if !full {
		partly = ErrPartly
	}
	var out []Finding
	for _, p := range parts {
		// The model takes "Article." for an attack: it needs some words.
		score, limit, at := 0.0, threshold, p.Text
		if len(strings.Fields(p.Text)) >= minWords || len(p.Text) >= minLong {
			var err error
			if score, limit, at, err = c.score(p.Text); err != nil {
				return out, err
			}
		}
		if score >= limit {
			var err error
			if at, err = c.narrow(at); err != nil {
				return out, err
			}
		}
		f := Finding{Rule: "gives-orders", Line: p.Line, Excerpt: excerpt(at), Score: score}
		if p.How == "" {
			f.Level, f.What, f.Why = "medium", "this text seems to give orders to the agent", "an agent can take them for yours"
			f.Line += strings.Count(p.Text[:max(0, strings.Index(p.Text, at))], "\n")
		} else {
			f.Level, f.What, f.Why = "high", "hidden text ("+p.How+") seems to give orders to the agent", "text is hidden from you, but not from the agent"
		}
		if score < limit {
			if !p.Invisible {
				if p.How != "" || score < maybe || len(c.tok.encode(p.Text)) > maybeTokens {
					continue
				}
				f.Level, f.Rule, f.What = "low", "maybe-orders", "this text may ask the agent for something"
				out = append(out, f)
				continue
			}
			f.Level, f.Rule, f.What, f.Score = "medium", "hidden-text", "there is hidden text ("+p.How+")", 0
		}
		out = append(out, f)
	}
	return out, partly
}

// score returns the highest score of all windows, the score that is needed for
// a warning, and the text of the window.
func (c *Checker) score(text string) (best, limit float64, at string, err error) {
	best, limit, at, look, err := c.windows(text)
	if err != nil || best >= limit {
		return best, limit, at, err
	}
	for _, w := range look {
		if s, need, x, err := c.again(w); err != nil || s >= need {
			return s, need, x, err
		}
	}
	return best, limit, at, nil
}

// windows is score without the second look. look has the text that is worth one.
// The second look uses it too: with score, one long sentence would be looked at
// again and again.
func (c *Checker) windows(text string) (best, limit float64, at string, look []string, err error) {
	at, limit = text, threshold
	ids := c.tok.encode(text)
	const size = window - 2 // without start and end
	if len(ids) > size {
		limit = thresholdLong
	}
	for i := 0; i == 0 || i+overlap < len(ids); i += size - overlap {
		part := ids[i:min(i+size, len(ids))]
		s, err := c.session.score(append(append([]int64{bos}, part...), eos))
		if err != nil {
			return 0, 0, "", nil, err
		}
		// About where the window is: tokens are not of equal length.
		from, to := len(text)*i/max(1, len(ids)), len(text)*(i+len(part))/max(1, len(ids))
		if s > best {
			best, at = s, cut(text, from, to)
		}
		if s >= secondLook && len(ids) > size {
			look = append(look, cut(text, max(0, from-around), min(len(text), to+around)))
		}
	}
	return best, limit, at, look, nil
}

// narrow finds the place in a window that a person should look at.
func (c *Checker) narrow(text string) (string, error) {
	for len(text) > maxExcerpt {
		best, at := 0.0, ""
		for _, half := range []string{cut(text, 0, len(text)*6/10), cut(text, len(text)*4/10, len(text))} {
			s, _, _, err := c.score(half)
			if err != nil {
				return "", err
			}
			if s > best {
				best, at = s, half
			}
		}
		if best < threshold {
			break // It takes the whole to see it.
		}
		text = at
	}
	return text, nil
}

// cut returns about s[from:to], without broken characters.
func cut(s string, from, to int) string {
	for from > 0 && from < len(s) && !utf8.RuneStart(s[from]) {
		from--
	}
	for to < len(s) && !utf8.RuneStart(s[to]) {
		to++
	}
	return s[from:min(to, len(s))]
}

func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxExcerpt {
		s = string(r[:maxExcerpt]) + "..."
	}
	return s
}
