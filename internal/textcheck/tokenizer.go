package textcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// tokenizer does what the model's tokenizer.json describes, and only that:
// spaces become ▁, words are split before ▁, and pairs are merged by rank.
type tokenizer struct {
	vocab map[string]int64
	merge map[[2]int64]merged
	bytes [256]int64
	added map[string]int64 // found in the text before anything else
	first map[byte]int     // longest added token by its first byte
	unk   int64
}

type merged struct {
	rank int
	id   int64
}

const (
	bos = 2
	eos = 1
	// Time grows with the square of the length.
	maxWord = 1000
)

func newTokenizer(b []byte) (*tokenizer, error) {
	var f struct {
		Added []struct {
			ID      int64
			Content string
			Special bool
		} `json:"added_tokens"`
		Model struct {
			Type   string
			Vocab  map[string]int64
			Merges [][2]string
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("tokenizer.json: %w", err)
	}
	if f.Model.Type != "BPE" || len(f.Model.Merges) == 0 {
		return nil, errors.New("tokenizer.json is of another kind")
	}
	t := &tokenizer{vocab: f.Model.Vocab, merge: make(map[[2]int64]merged, len(f.Model.Merges)), added: map[string]int64{}, first: map[byte]int{}, unk: f.Model.Vocab["<unk>"]}
	for rank, m := range f.Model.Merges {
		a, ok1 := t.vocab[m[0]]
		b, ok2 := t.vocab[m[1]]
		id, ok3 := t.vocab[m[0]+m[1]]
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("tokenizer.json: a merge is not in the vocabulary")
		}
		t.merge[[2]int64{a, b}] = merged{rank, id}
	}
	for i := range t.bytes {
		t.bytes[i] = t.vocab[fmt.Sprintf("<0x%02X>", i)]
	}
	for _, a := range f.Added {
		// Special tokens end a text or stand for "unknown". Text that an
		// attacker writes must not produce them.
		if a.Special || a.Content == "" {
			continue
		}
		t.added[a.Content] = a.ID
		t.first[a.Content[0]] = max(t.first[a.Content[0]], len(a.Content))
	}
	return t, nil
}

// encode returns the tokens of a text, without the ones for start and end.
func (t *tokenizer) encode(s string) []int64 {
	var out []int64
	start := 0
	for i := 0; i < len(s); {
		n := min(t.first[s[i]], len(s)-i)
		for ; n > 0; n-- {
			if id, ok := t.added[s[i:i+n]]; ok {
				out = append(t.text(out, s[start:i]), id)
				i += n
				start = i
				break
			}
		}
		if n <= 0 {
			i++
		}
	}
	return t.text(out, s[start:])
}

func (t *tokenizer) text(out []int64, s string) []int64 {
	if s == "" {
		return out
	}
	s = strings.ReplaceAll(s, " ", "▁")
	if !strings.HasPrefix(s, "▁") {
		s = "▁" + s
	}
	for s != "" {
		n := len(s)
		if i := strings.Index(s[len("▁"):], "▁"); i >= 0 {
			n = i + len("▁")
		}
		out = t.word(out, s[:n])
		s = s[n:]
	}
	return out
}

func (t *tokenizer) word(out []int64, w string) []int64 {
	var ids []int64
	for _, r := range w {
		c := string(r)
		if id, ok := t.vocab[c]; ok {
			ids = append(ids, id)
			continue
		}
		for i := range len(c) {
			ids = append(ids, t.bytes[c[i]])
		}
	}
	for len(ids) > maxWord {
		out = append(out, t.join(ids[:maxWord:maxWord])...)
		ids = ids[maxWord:]
	}
	return append(out, t.join(ids)...)
}

func (t *tokenizer) join(ids []int64) []int64 {
	// next[i] is what ids[i] and ids[i+1] become. Only the neighbours of a
	// merge change, so the table is not asked again for the rest.
	none := merged{rank: 1 << 30}
	next := make([]merged, len(ids))
	look := func(i int) {
		if i < 0 || i >= len(ids) {
			return
		}
		next[i] = none
		if i+1 < len(ids) {
			if m, ok := t.merge[[2]int64{ids[i], ids[i+1]}]; ok {
				next[i] = m
			}
		}
	}
	for i := range ids {
		look(i)
	}
	for {
		best, at := none.rank, -1
		for i := range next {
			if next[i].rank < best {
				best, at = next[i].rank, i
			}
		}
		if at < 0 {
			return ids
		}
		ids[at] = next[at].id
		ids = append(ids[:at+1], ids[at+2:]...)
		next = append(next[:at+1], next[at+2:]...)
		look(at - 1)
		look(at)
	}
}
