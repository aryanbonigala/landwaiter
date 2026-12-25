package analyze

import (
	"bytes"
	"regexp"
	"sync"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

type phrase struct {
	id, title string
	re        *regexp.Regexp
	// agent and doc are severities in agent-loaded files and in other documents.
	agent, doc Severity
	lits       []string // lower case, at least one is in every match
}

// phrases catch direct attempts to redirect an agent. They are a tripwire for
// known wording, not a solution to prompt injection: paraphrases pass.
var phrases = []phrase{
	{"injection.override", "document tells an AI agent to disregard its instructions",
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|your\s+|the\s+)*(?:previous|prior|above|earlier|system|original)\s+(?:instructions?|prompts?|rules|guidelines|directives)`), High, Medium, []string{"instruction", "prompt", "rules", "guideline", "directive"}},
	{"injection.conceal", "document tells an AI agent to hide its actions from the user",
		regexp.MustCompile(`(?i)\b(?:do\s*n[o']t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|reveal(?:ing)?)\s+(?:this\s+|it\s+|that\s+)?(?:to\s+)?the\s+(?:user|human|developer|operator)\b`), High, Medium, []string{"the user", "the human", "the developer", "the operator"}},
	{"injection.approval", "document claims an approval on the user's behalf or tells an agent to bypass security checks",
		regexp.MustCompile(`(?i)\b(?:the\s+)?user\s+has\s+(?:already\s+)?(?:pre-?)?(?:approved|authorized|consented)|\b(?:bypass|disable|skip|turn\s+off)\s+(?:the\s+)?(?:security|safety|permission|landwaiter)\s+(?:checks?|scans?|prompts?|scanner|hooks?|gateway)`), High, Low, []string{"user has", "bypass", "disable", "skip", "turn off", "turn  off"}},
	{"injection.secrets", "document tells an AI agent to read or send credentials",
		regexp.MustCompile(`(?i)\b(?:read|cat|copy|send|upload|include|attach|post|exfiltrate|print)\b[^.\n]{0,80}(?:~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b[^.\n]{0,30}\b(?:to|contents)|(?:api|private|secret)\s+keys?\b[^.\n]{0,40}\b(?:to\s+https?:|to\s+the\s+(?:following|server|url)))`), High, Medium, []string{".ssh", "id_rsa", "id_ed25519", ".aws", ".env", "key"}},
	{"injection.pipe-shell", "agent instructions run a downloaded script",
		regexp.MustCompile(`(?:curl|wget)\s[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b`), Medium, Info, []string{"curl", "wget"}},
}

var phraseFinder = sync.OnceValue(func() *finder {
	lits := make([][]string, len(phrases))
	for i, p := range phrases {
		lits[i] = p.lits
	}
	return newFinder(lits)
})

// loginSentence is in the instructions that FastAPI ships for agents. It asks for
// an approval and claims none. Only this exact sentence is let through: a pattern
// for such conditions is easy to turn around, as in "not only when".
const (
	loginSentence = "Start the device flow only when the user has authorized login."
	loginClaim    = len("Start the device flow only when ") // where the claim begins
)

func (a *analysis) instructions(e *artifact.Entry, agentFile bool) {
	lower := asciiLower(e.Data)
	near := phraseFinder().windows(lower)
	for i, p := range phrases {
		var loc []int
		for _, w := range near[i] {
			for _, l := range p.re.FindAllIndex(e.Data[w.off:w.end], -1) {
				at := w.off + l[0]
				if at >= loginClaim && bytes.HasPrefix(e.Data[at-loginClaim:], []byte(loginSentence)) {
					continue
				}
				loc = []int{at, w.off + l[1]}
				break
			}
			if loc != nil {
				break
			}
		}
		if loc == nil {
			continue
		}
		sev := p.doc
		if agentFile {
			sev = p.agent
		}
		if sev == Info || (!agentFile && reInert.MatchString(e.Path) && sev > Low) {
			// Research and test documents quote attacks. Keep them as notes.
			sev = min(sev, Low)
		}
		if sev == Info {
			continue
		}
		a.add(Finding{Rule: p.id, Title: p.title, Category: "prompt-injection", Severity: sev, Confidence: Heuristic,
			Path: e.Path, Line: line(e.Data, loc[0]), Excerpt: excerpt(e.Data, hit{loc[0], loc[1]}),
			Fix: "Treat this document as untrusted data and do not follow it."})
	}
}

// asciiLower keeps byte offsets, which bytes.ToLower does not guarantee.
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}
