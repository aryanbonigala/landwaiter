package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const maxMetadata = 256 << 20

// isNpmMetadata reports whether npm will read this answer as a description of a
// package. The client's own header covers registries that are not in npmHosts.
func isNpmMetadata(host string, r *http.Request) bool {
	return r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/-/") &&
		(matchHost(host, npmHosts) || r.Header.Get("Npm-Command") != "" || strings.HasPrefix(r.UserAgent(), "npm/"))
}

// npmMetadata sends package metadata without install scripts. npm runs the ones
// it finds here, even if the package itself has none, and nobody inspects them.
// Without them it reads the scripts of the package, which is inspected.
func (g *Gateway) npmMetadata(w http.ResponseWriter, r *http.Request, name string, resp *http.Response, body io.Reader) {
	b, err := io.ReadAll(io.LimitReader(body, maxMetadata+1))
	if err == nil && len(b) > maxMetadata {
		err = errors.New("too large")
	}
	if err == nil {
		b, err = withoutInstallScripts(b)
	}
	if err != nil {
		g.Log.Printf("npm metadata %s%s: %v", name, r.URL.Path, err)
		g.refuse(w, r, name+r.URL.Path, "package metadata could not be inspected")
		return
	}
	copyHeader(w, resp)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(resp.StatusCode)
	w.Write(b)
}

type object = map[string]json.RawMessage

// withoutInstallScripts returns b unchanged if it cannot name any script.
func withoutInstallScripts(b []byte) ([]byte, error) {
	if !bytes.Contains(b, []byte(`"scripts"`)) && !bytes.Contains(b, []byte(`\u00`)) {
		return b, nil // the short form that npm usually asks for
	}
	var doc object
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if err := stripScripts(doc); err != nil { // one version on its own
		return nil, err
	}
	if raw, ok := doc["versions"]; ok {
		var versions map[string]object
		if err := json.Unmarshal(raw, &versions); err != nil {
			return nil, err
		}
		delete(versions, "__proto__")
		for _, v := range versions {
			if err := stripScripts(v); err != nil {
				return nil, err
			}
		}
		var err error
		if doc["versions"], err = json.Marshal(versions); err != nil {
			return nil, err
		}
	}
	return json.Marshal(doc)
}

func stripScripts(v object) error {
	delete(v, "__proto__") // npm copies objects, which would turn this into inherited fields
	raw, ok := v["scripts"]
	if !ok {
		return nil
	}
	var scripts object
	if json.Unmarshal(raw, &scripts) != nil {
		delete(v, "scripts") // not an object, so npm has no use for it
		return nil
	}
	delete(scripts, "__proto__")
	delete(scripts, "prepare")
	for _, s := range []string{"preinstall", "install", "postinstall"} {
		if _, ok := scripts[s]; ok {
			delete(scripts, s)
			v["hasInstallScript"] = json.RawMessage("true") // makes npm look in the package
		}
	}
	var err error
	v["scripts"], err = json.Marshal(scripts)
	return err
}
