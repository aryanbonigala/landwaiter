package enforce

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"syscall"
)

const mostGit = 16 << 20 // bytes of hooks and configuration

// copyGit copies the hooks and the configuration of a repository to dir and returns
// the paths of those there are. Docker follows links on the host, so mounting them from
// the workspace would let an agent reach any file of the user with a link, which it
// could also put there while a second one starts. The copy never leaves the workspace.
func copyGit(ws, dir string) (found []string, err error) {
	root, err := os.OpenRoot(ws)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if st, err := root.Lstat(".git"); errors.Is(err, fs.ErrNotExist) || err == nil && st.Mode().IsRegular() {
		return nil, nil // no repository, or one that is kept elsewhere
	} else if err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, errors.New("the .git of the workspace is a link, which could lead to any of your files")
	}
	left, files := int64(mostGit), 1000
	for _, p := range []string{".git/hooks", ".git/config"} {
		st, err := root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s in the workspace is a link or no ordinary file, and could lead to any of your files", p)
		}
		err = fs.WalkDir(root.FS(), p, func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if files--; files < 0 {
				return errors.New("more than 1000 files")
			}
			rel, err := filepath.Rel(filepath.FromSlash(path.Dir(p)), filepath.FromSlash(name))
			if err != nil {
				return err
			}
			to := filepath.Join(dir, rel)
			switch {
			case d.IsDir():
				return os.Mkdir(to, 0o700)
			case d.Type()&fs.ModeSymlink != 0: // it leads somewhere in the container
				target, err := root.Readlink(name)
				if err != nil {
					return err
				}
				return os.Symlink(target, to)
			}
			n, err := copyPlain(root, name, to, left)
			left -= n
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("cannot protect %s in the workspace: %w", p, err)
		}
		found = append(found, p)
	}
	return found, nil
}

func copyPlain(root *os.Root, name, to string, most int64) (int64, error) {
	in, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a pipe would wait forever
	if err != nil {
		return 0, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is no ordinary file", name)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600|st.Mode().Perm()&0o100)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(in, most+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > most {
		err = errors.New("more than 16 MB")
	}
	return n, err
}
