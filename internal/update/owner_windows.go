package update

import (
	"errors"
	"os"
	"path/filepath"
)

// exe is how the names of programs end.
const exe = ".exe"

// replace puts the file at from in the place of the program at to. Windows does not
// overwrite a program that runs, but lets it be renamed. Install removes it later.
func replace(from, to string) error {
	aside, err := os.CreateTemp(filepath.Dir(to), ".landwaiter-update-*"+exe)
	if err != nil {
		return err
	}
	if err := errors.Join(aside.Close(), os.Remove(aside.Name()), os.Rename(to, aside.Name())); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return errors.Join(err, os.Rename(aside.Name(), to))
	}
	os.Remove(aside.Name()) // fails if it runs
	return nil
}

// sameOwner has nothing to do: a new file gets its rights from the folder.
func sameOwner(*os.File, os.FileInfo) error { return nil }
