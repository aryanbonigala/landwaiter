package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNpmMetadataLosesInstallScripts(t *testing.T) {
	const evil = `"touch /tmp/x"`
	for name, tc := range map[string]struct{ in, want string }{
		"short form is untouched": {`{"versions":{"1.0.0":{"hasInstallScript":true}}, "x":1}`, `{"versions":{"1.0.0":{"hasInstallScript":true}}, "x":1}`},
		"full":                    {`{"versions":{"1.0.0":{"scripts":{"postinstall":` + evil + `,"test":"t"}}}}`, `{"versions":{"1.0.0":{"hasInstallScript":true,"scripts":{"test":"t"}}}}`},
		"hidden key":              {`{"versions":{"1.0.0":{"\u0073cripts":{"\u0069nstall":` + evil + `}}}}`, `{"versions":{"1.0.0":{"hasInstallScript":true,"scripts":{}}}}`},
		"inherited":               {`{"versions":{"1.0.0":{"__proto__":{"scripts":{"install":` + evil + `}}}}}`, `{"versions":{"1.0.0":{}}}`},
		"one version":             {`{"name":"x","scripts":{"preinstall":` + evil + `}}`, `{"hasInstallScript":true,"name":"x","scripts":{}}`},
		"no install script":       {`{"versions":{"1.0.0":{"scripts":{"test":"t"}}}}`, `{"versions":{"1.0.0":{"scripts":{"test":"t"}}}}`},
		"not an object":           {`{"versions":{"1.0.0":{"scripts":[1]}}}`, `{"versions":{"1.0.0":{}}}`},
	} {
		if got, err := withoutInstallScripts([]byte(tc.in)); err != nil || string(got) != tc.want {
			t.Errorf("%s: %s, %v", name, got, err)
		}
	}
	if _, err := withoutInstallScripts([]byte(`{"scripts":`)); err == nil {
		t.Error("broken metadata was passed on")
	}
}

func TestNpmMetadataThroughTheGateway(t *testing.T) {
	doc := `{"versions":{"1.0.0":{"scripts":{"install":"touch /tmp/x"}}}}`
	r := newRig(t, false, serve([]byte(doc)))
	for u, hdr := range map[string][]string{
		"https://registry.npmjs.org/x":         nil,
		"https://registry.npmjs.org/ipaddr.js": nil,
		"https://npm.corp.example/x":           {"Npm-Command", "install"},
	} {
		code, b, h := r.get(u, hdr...)
		if code != 200 || strings.Contains(string(b), "touch") || !json.Valid(b) {
			t.Errorf("%s: %d %s %v", u, code, b, h)
		}
	}
	if _, b, _ := r.get("https://api.example/x"); string(b) != doc {
		t.Errorf("other JSON was changed: %s", b)
	}
	r = newRig(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, doc)
	})
	if _, b, _ := r.get("https://npm.corp.example/x", "Npm-Command", "install"); strings.Contains(string(b), "touch") {
		t.Errorf("mislabelled metadata kept its script: %s", b)
	}
	r = newRig(t, false, serve([]byte(`{"scripts":`)))
	if code, _, h := r.get("https://registry.npmjs.org/x"); code != 403 {
		t.Errorf("broken metadata: %d %v", code, h)
	}
}
