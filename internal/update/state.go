package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const stateFile = "update.json"

// PreviousFile is the program before the last update, in the folder of landwaiter.
const PreviousFile = "previous-version"

// State is what the last attempt to update came to.
type State struct {
	When    time.Time `json:"when"`
	Version string    `json:"version,omitempty"` // installed, or not installed if there is a problem
	Problem string    `json:"problem,omitempty"`
}

// Save remembers s. A failure to do so must not stop the gateway.
func Save(home string, s State) {
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	// A new file each time, because one that root wrote cannot be changed in place.
	f, err := os.CreateTemp(home, ".update-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	f.Chmod(0o644) // with sudo it belongs to root, and the user has to read it
	if f.Close() == nil && err == nil {
		os.Rename(f.Name(), filepath.Join(home, stateFile))
	}
}

// Load returns the zero State if nothing is known.
func Load(home string) (s State) {
	b, err := os.ReadFile(filepath.Join(home, stateFile))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return State{}
	}
	return s
}

// Back tells how to return to the program before the last update, if version came with
// it and its gateway has not looked for the next one yet, a minute after its start. Going back is left to a person, because an older
// version can have a gap that the newer one closes.
func Back(home, version, self string) string {
	previous := filepath.Join(home, PreviousFile)
	if s := Load(home); s.Version != version || s.Problem != "" {
		return ""
	}
	if _, err := os.Stat(previous); err != nil {
		return ""
	}
	return fmt.Sprintf(". landwaiter was updated to %s before this. To go back, the user can move %s to %s and set update_after_days to 0", version, previous, self)
}

// Note says what a person should know, if there is anything.
func (s State) Note() string {
	if s.Problem == "" {
		return ""
	}
	what := "look for a new version"
	if s.Version != "" {
		what = "update itself to " + s.Version
	}
	return fmt.Sprintf("landwaiter could not %s on %s: %s. The version you have keeps working.", what, s.When.Local().Format("2 January 15:04"), s.Problem)
}
