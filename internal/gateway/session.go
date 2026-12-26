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

// agent is what the client called itself when it opened the tunnel, because that
// decides whether its next connection is inspected.
func agent(r *http.Request) string {
	if s, ok := r.Context().Value(agentKey{}).(string); ok {
		return s
	}
	return r.UserAgent()
}

func session(ctx context.Context) string {
	s, _ := ctx.Value(sessionKey{}).(string)
	return s
}
