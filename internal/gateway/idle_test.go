package gateway

import (
	"net/http"
	"testing"
	"time"
)

// The restart after an update waits for Idle, so a running download has to count.
func TestIdle(t *testing.T) {
	started, finish := make(chan bool), make(chan bool)
	r := newRig(t, false, func(w http.ResponseWriter, _ *http.Request) {
		started <- true
		<-finish
		w.Write([]byte("hello"))
	})
	if r.g.Idle() < time.Hour {
		t.Error("a gateway that nobody has used is not idle")
	}
	done := make(chan bool)
	go func() {
		defer close(done)
		if resp, err := r.client.Get("https://registry.npmjs.org/x"); err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	if d := r.g.Idle(); d != 0 {
		t.Errorf("idle for %v during a download", d)
	}
	finish <- true
	<-done
	r.client.CloseIdleConnections()
	for end := time.Now().Add(5 * time.Second); r.g.Idle() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still busy after the download")
		}
	}
	if d := r.g.Idle(); d > 10*time.Second {
		t.Errorf("idle for %v right after a download", d)
	}
}
