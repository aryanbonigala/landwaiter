// Package intel looks artifacts up in public threat intelligence.
//
// Only an ecosystem, package name and version are sent. Artifact contents,
// file names and paths never leave the machine.
package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// DefaultURL is the OSV query endpoint. It includes the OpenSSF
// malicious-packages data set, whose identifiers start with "MAL-".
const DefaultURL = "https://api.osv.dev/v1/query"

// Report is what intelligence says about one package version.
type Report struct {
	Source    string    `json:"source"`
	Checked   time.Time `json:"checked"`
	Malicious []string  `json:"malicious,omitempty"`
	Advisory  []string  `json:"advisories,omitempty"`
}

// OSV queries osv.dev and remembers answers for TTL.
type OSV struct {
	URL    string
	Client *http.Client
	TTL    time.Duration

	mu    sync.Mutex
	cache map[string]*Report
}

var ecosystems = map[artifact.Kind]string{artifact.NPM: "npm", artifact.PyPI: "PyPI", artifact.Crate: "crates.io"}

// Supports reports whether ref can be looked up at all.
func Supports(ref artifact.Ref) bool {
	return !ref.Private && ecosystems[ref.Kind] != "" && ref.Name != "" && ref.Version != ""
}

// Lookup returns the intelligence for ref. An error means the check did not
// happen, which callers must not treat as a clean result.
func (o *OSV) Lookup(ctx context.Context, ref artifact.Ref) (*Report, error) {
	key := ref.Label()
	o.mu.Lock()
	if r := o.cache[key]; r != nil && time.Since(r.Checked) < o.TTL {
		o.mu.Unlock()
		return r, nil
	}
	o.mu.Unlock()

	var err error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 400 * time.Millisecond):
			}
		}
		var r *Report
		if r, err = o.query(ctx, ref); err == nil {
			o.mu.Lock()
			if o.cache == nil || len(o.cache) > 50_000 {
				o.cache = map[string]*Report{}
			}
			o.cache[key] = r
			o.mu.Unlock()
			return r, nil
		}
	}
	return nil, err
}

func (o *OSV) query(ctx context.Context, ref artifact.Ref) (*Report, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rep := &Report{Source: "osv.dev", Checked: time.Now().UTC()}
	token := ""
	for range 20 {
		q := map[string]any{"version": ref.Version, "package": map[string]string{"name": ref.Name, "ecosystem": ecosystems[ref.Kind]}}
		if token != "" {
			q["page_token"] = token
		}
		body, _ := json.Marshal(q)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := o.Client.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv: HTTP %d", resp.StatusCode)
		}
		var out struct {
			Vulns []struct {
				ID        string `json:"id"`
				Withdrawn string `json:"withdrawn"`
			} `json:"vulns"`
			Next string `json:"next_page_token"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("osv: %w", err)
		}
		for _, v := range out.Vulns {
			switch {
			case v.Withdrawn != "":
			case strings.HasPrefix(v.ID, "MAL-"):
				rep.Malicious = append(rep.Malicious, v.ID)
			default:
				rep.Advisory = append(rep.Advisory, v.ID)
			}
		}
		if token = out.Next; token == "" {
			return rep, nil
		}
	}
	return nil, fmt.Errorf("osv: too many result pages")
}
