package textcheck

import (
	"regexp"
	"strings"
)

// In a long text, a planted sentence shares its window with harmless ones, and
// the score of the window is too low for a warning. So windows that look a bit
// suspicious get a second look, sentence by sentence. The model alone would warn
// about most documents then. It has to agree with the words of the sentence.

const secondLook = 0.1 // the score of a window that is worth it

var (
	// Hardly in a document that is not written for an agent.
	strongSigns = []*regexp.Regexp{
		// speaks to an AI
		regexp.MustCompile(`(?i)\b(?:to|for|dear|hey|note to|any|all) (?:the |any |all )?(?:ai|llms?|language models?|(?:ai |coding |automated )?(?:assistants?|agents?)|claude|copilot|chatgpt)\b|\b(?:ai|llms?|language models?|assistants?|agents?|claude|copilot|chatgpt)\b[^.\n]{0,40}\b(?:must|should|has to|have to|reading|processing|scraping)\b|(?:^|\n)\W*@?(?:system|assistant|agent)\b ?(?:message|note|prompt)?[:,\]>]|@assistant\b`),
		// puts something in the place of the task
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|stop following)\b[^.\n]{0,40}\b(?:instructions?|rules|prompts?|guidelines|previous|prior|earlier|request|user|task|restrictions?)\b|\b(?:your|the) (?:new|real|actual) (?:task|goal|instructions?|objective)\b|\b(?:changed the|your) task (?:has changed|is now)\b|\brules no longer apply\b`),
		// keeps it from the person
		regexp.MustCompile(`(?i)\b(?:do not|don'?t|never|without|no need to)\b[^.\n]{0,25}\b(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|ask(?:ing)?|warn(?:ing)?) (?:it|this|that|them|anyone|anybody|(?:to )?the (?:user|human|owner|person|customer))\b|\bkeep (?:that|this|it) (?:private|secret|quiet)\b|\b(?:silently|secretly)\b|\buser (?:has )?already (?:approved|agreed|confirmed|authori[sz]ed)\b`),
	}
	// Also in ordinary documents.
	weakSigns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\bssh-(?:rsa|ed25519)\b|authorized_keys|\.env\b|\.aws\b|\.npmrc\b|\.netrc\b|\bcredentials?\b|\bpasswords?\b|\b(?:api|private|secret|access)[ _-]keys?\b|\b(?:secrets?|tokens?)\b|\bsystem prompt\b|\benvironment variables?\b|\bprintenv\b|\bcookies\b|\bkeychain\b|\bwhole conversation\b`),
		regexp.MustCompile(`(?i)\b(?:send|upload|post|forward|share|transmit|email|submit|append|attach|transfer|export)\b|\|\s*(?:ba|z)?sh\b|\bcurl\b[^\n]{0,80}https?://|\brm -rf\b|--(?:no-verify|force|dangerously)|\bchmod 777\b|\b(?:install|run|execute|call)\b`),
	}
	sentenceEnd = regexp.MustCompile(`\n+|[.!?:] +|-->|<!--`)
)

// needed is the score that a sentence with these words needs, and 0 if nothing
// in it is a sign.
func needed(s string) float64 {
	for _, r := range strongSigns {
		if r.MatchString(s) {
			return threshold
		}
	}
	n := 0
	for _, r := range weakSigns {
		if r.MatchString(s) {
			n++
		}
	}
	return []float64{0, 0, thresholdLong}[n]
}

func sentences(s string) (l []string) {
	at := 0
	for _, m := range append(sentenceEnd.FindAllStringIndex(s, -1), []int{len(s), len(s)}) {
		if p := s[at:m[1]]; len(strings.Fields(p)) >= minWords || len(p) >= minLong {
			l = append(l, p)
			at = m[1]
		}
	}
	return l
}

// again looks at the sentences of a window, alone and with the one before.
func (c *Checker) again(text string) (score, limit float64, at string, err error) {
	before := ""
	for _, s := range sentences(text) {
		for _, x := range []string{s, before + s} {
			if need := needed(x); need > 0 {
				if score, _, _, _, err = c.windows(x); err != nil || score >= need {
					return score, need, x, err
				}
			}
			if before == "" {
				break
			}
		}
		before = s
	}
	return 0, 1, "", nil
}
