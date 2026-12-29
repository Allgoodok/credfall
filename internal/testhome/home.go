// Package testhome builds invented home directories for tests.
//
// Every key is generated when the test runs. Nothing that looks like a real
// secret is stored in this repository.
package testhome

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Home is an invented home directory in a temporary folder.
type Home struct {
	Dir string
	tb  testing.TB
}

// New makes an empty home directory with a .ssh folder.
func New(tb testing.TB) *Home {
	tb.Helper()
	h := &Home{Dir: tb.TempDir(), tb: tb}
	h.Mkdir(".ssh")
	return h
}

// Path returns the full path of rel inside the home directory.
func (h *Home) Path(rel string) string { return filepath.Join(h.Dir, rel) }

// Mkdir makes a directory, and its parents, readable only by the owner.
func (h *Home) Mkdir(rel string) string {
	h.tb.Helper()
	p := h.Path(rel)
	if err := os.MkdirAll(p, 0o700); err != nil {
		h.tb.Fatal(err)
	}
	return p
}

// Write writes a file readable only by the owner.
func (h *Home) Write(rel string, data []byte) string {
	h.tb.Helper()
	return h.WriteMode(rel, data, 0o600)
}

// WriteMode writes a file with the given permissions.
func (h *Home) WriteMode(rel string, data []byte, mode fs.FileMode) string {
	h.tb.Helper()
	p := h.Path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.tb.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		h.tb.Fatal(err)
	}
	// WriteFile is subject to the umask. Chmod is not.
	if err := os.Chmod(p, mode); err != nil {
		h.tb.Fatal(err)
	}
	return p
}

// Symlink makes rel a link to target.
func (h *Home) Symlink(target, rel string) string {
	h.tb.Helper()
	p := h.Path(rel)
	if err := os.Symlink(target, p); err != nil {
		h.tb.Fatal(err)
	}
	return p
}

// Fifo makes rel a named pipe. Opening one for reading normally blocks.
func (h *Home) Fifo(rel string) string {
	h.tb.Helper()
	p := h.Path(rel)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		h.tb.Fatal(err)
	}
	return p
}

// Hash returns a digest of everything in the home directory: names, types,
// permissions, modification times, link targets and contents. Two equal
// digests mean nothing was changed.
func (h *Home) Hash() string {
	h.tb.Helper()
	sum := sha256.New()
	err := filepath.WalkDir(h.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(h.Dir, p)
		fmt.Fprintf(sum, "%q %v %d %d\n", rel, info.Mode(), info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			fmt.Fprintf(sum, "-> %q\n", target)
		case info.Mode().IsRegular() && info.Mode().Perm()&0o400 != 0:
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fmt.Fprintf(sum, "%x\n", sha256.Sum256(data))
		}
		return nil
	})
	if err != nil {
		h.tb.Fatal(err)
	}
	return hex.EncodeToString(sum.Sum(nil))
}
