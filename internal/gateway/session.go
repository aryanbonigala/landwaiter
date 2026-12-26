package gateway

import (
	"context"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
)

// Sessions label downloads so that each agent is told only about its own. The
// label is the user name in the proxy URL. It is not authentication, and
// clients that omit it are simply unlabelled.
type sessionKey struct{}

var reSession = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func withSession(ctx context.Context, header string) context.Context {
	enc, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return ctx
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ctx
	}
	user, _, _ := strings.Cut(string(b), ":")
	if !reSession.MatchString(user) {
		return ctx
	}
	return context.WithValue(ctx, sessionKey{}, user)
}

type agentKey struct{}

// nextAgent is the name under which the client will ask for an address with this
// scheme. A plain request carries its own name, a tunnel the one in CONNECT, and
// curl and Python can send different ones. If the client has not opened a tunnel
// yet, its name there is unknown.
func nextAgent(r *http.Request, scheme string) string {
	if scheme == "http" {
		return r.UserAgent()
	}
	s, _ := r.Context().Value(agentKey{}).(string)
	return s
}

func session(ctx context.Context) string {
	s, _ := ctx.Value(sessionKey{}).(string)
	return s
}
