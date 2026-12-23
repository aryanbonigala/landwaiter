package analyze

import (
	"bytes"
	"fmt"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"os"
	"testing"
	"time"
)

func TestProfMatchers(t *testing.T) {
	p := os.Getenv("PROF")
	if p == "" {
		t.Skip()
	}
	f, _ := os.Open(p)
	st, _ := f.Stat()
	c := artifact.Open(f, st.Size(), "x.tgz", artifact.DefaultLimits)
	for i := range matchers {
		m := &matchers[i]
		s := time.Now()
		n := 0
		for _, e := range c.Entries {
			for _, l := range m.lits {
				if bytes.Contains(e.Data, []byte(l)) {
					n += len(e.Data)
					m.re.FindIndex(e.Data)
					break
				}
			}
		}
		if d := time.Since(s); d > 100*time.Millisecond {
			fmt.Println(d, n, m.re.String()[:60])
		}
	}
}
