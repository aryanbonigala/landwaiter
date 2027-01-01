package private

import (
	"errors"
	"os"
	"path/filepath"
)

// Holds reports whether dir is p or a folder above it, or if that cannot be told. It
// compares the folders and not their names: a path can be relative, go through a link
// or have other capitals.
func Holds(dir, p string) bool {
	want, err := os.Stat(dir)
	if err != nil {
		return true
	}
	p, err = filepath.Abs(p)
	if err != nil {
		return true
	}
	paths := []string{p}
	real, err := resolve(p, 0)
	if err != nil {
		return true
	}
	paths = append(paths, real)
	for _, p := range paths {
		for {
			if is, err := os.Stat(p); err == nil && os.SameFile(is, want) {
				return true
			}
			up := filepath.Dir(p)
			if up == p {
				break
			}
			p = up
		}
	}
	return false
}

// resolve follows all links of a path, also if the end of it does not exist yet.
func resolve(p string, links int) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err == nil || !os.IsNotExist(err) {
		return real, err
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p, nil
	}
	if to, err := os.Readlink(p); err == nil { // a link to something that is not there
		if links++; links > 40 {
			return "", errors.New("too many links")
		}
		if !filepath.IsAbs(to) {
			if dir, err = resolve(dir, links); err != nil {
				return "", err
			}
			to = filepath.Join(dir, to)
		}
		return resolve(to, links)
	}
	if dir, err = resolve(dir, links); err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(p)), nil
}
