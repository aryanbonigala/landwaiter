//go:build !windows

// Package private makes folders that only their owner can use.
package private

import "os"

// MkdirAll makes a folder, and those above it, for its owner alone.
func MkdirAll(path string) error { return os.MkdirAll(path, 0o700) }
