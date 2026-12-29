// Package scan reads files safely and runs the finders.
package scan

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const (
	// MaxFileSize is the largest file that is read.
	MaxFileSize = 1 << 20
	// MaxLines is the largest number of lines a file may have.
	MaxLines = 10000
)

// Home says where to look.
type Home struct {
	// Dir is the home directory, as an absolute path.
	Dir string
	// Env is the environment the finders may read. It is empty when the
	// home directory was given with --home, so that an invented home never
	// picks up settings from the real machine.
	Env map[string]string
	// Confined is true when the home directory was given with --home.
	// Nothing outside Dir is then read, whatever a link or setting points to.
	Confined bool
}

// Problem is something that could not be checked. Reason is a fixed sentence
// and never holds file content.
type Problem struct {
	Path   string
	Line   int
	Reason string
}

// Status is the outcome of Reader.Read.
type Status int

const (
	// OK means the file was read.
	OK Status = iota
	// Duplicate means the real file behind this path was already read.
	Duplicate
	// Skipped means the file was not read. Unless it is a directory, a
	// Problem has been recorded.
	Skipped
)

// File is a file that was read.
type File struct {
	// Path is the path that was asked for.
	Path string
	// Real is the path after links are followed.
	Real string
	// First is the path that first led to this real file. It differs from
	// Path only when the status is Duplicate.
	First string
	Mode  fs.FileMode
	Data  []byte
}

// Reader reads files for the finders. Each real file is read once.
type Reader struct {
	home     Home
	root     string
	seen     map[string]string
	problems []Problem
	checked  []string
}

// NewReader returns a Reader for home.
func NewReader(home Home) *Reader {
	root := home.Dir
	if real, err := filepath.EvalSymlinks(home.Dir); err == nil {
		root = real
	}
	return &Reader{home: home, root: root, seen: map[string]string{}}
}

// Home returns the home the Reader was made for.
func (r *Reader) Home() Home { return r.home }

// Problems returns everything that could not be checked, in order.
func (r *Reader) Problems() []Problem { return r.problems }

// Checked returns the places that were looked at.
func (r *Reader) Checked() []string { return r.checked }

// AddProblem records something that could not be checked.
func (r *Reader) AddProblem(path string, line int, reason string) {
	r.problems = append(r.problems, Problem{Path: path, Line: line, Reason: reason})
}

func (r *Reader) outside(real string) bool {
	if !r.home.Confined {
		return false
	}
	rel, err := filepath.Rel(r.root, real)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

const reasonOutside = "points outside the directory given with --home; not read"

// resolve follows links in path and records a problem if that fails.
func (r *Reader) resolve(path string) (string, bool) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		reason := "can't be opened"
		if li, lerr := os.Lstat(path); lerr == nil && li.Mode()&fs.ModeSymlink != 0 {
			reason = "is a link that leads nowhere"
		} else if errors.Is(err, fs.ErrNotExist) {
			reason = "doesn't exist"
		} else if errors.Is(err, fs.ErrPermission) {
			reason = "no permission to read"
		}
		r.AddProblem(path, 0, reason)
		return "", false
	}
	if r.outside(real) {
		r.AddProblem(path, 0, reasonOutside)
		return "", false
	}
	return real, true
}

// List returns the names of the entries in dir that are not directories, in
// order. A directory that doesn't exist is not a problem.
func (r *Reader) List(dir string) []string {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		r.checked = append(r.checked, dir+" (doesn't exist)")
		return nil
	}
	real, ok := r.resolve(dir)
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		reason := "can't be opened"
		if errors.Is(err, fs.ErrPermission) {
			reason = "no permission to read"
		}
		r.AddProblem(dir, 0, reason)
		return nil
	}
	r.checked = append(r.checked, dir)
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// Read reads one file.
//
// Links are followed, and the real file is read once however many paths lead
// to it. Only regular files are opened: never a socket, a device or a named
// pipe. A file that can't be read becomes a Problem and is never skipped
// silently.
func (r *Reader) Read(path string) (File, Status) {
	real, ok := r.resolve(path)
	if !ok {
		return File{Path: path}, Skipped
	}
	skip := func(reason string) (File, Status) {
		r.AddProblem(path, 0, reason)
		return File{Path: path, Real: real}, Skipped
	}

	li, err := os.Lstat(real)
	if err != nil {
		return skip("can't be opened")
	}
	if li.IsDir() {
		return File{Path: path, Real: real}, Skipped
	}
	if first, dup := r.seen[real]; dup {
		return File{Path: path, Real: real, First: first}, Duplicate
	}
	r.seen[real] = path
	if !li.Mode().IsRegular() {
		return skip("not a regular file; not opened")
	}

	// O_NONBLOCK keeps a named pipe swapped in after the check above from
	// hanging the scan. O_NOFOLLOW refuses a link swapped in the same way.
	f, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return skip("no permission to read")
		}
		return skip("can't be opened")
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return skip("not a regular file; not opened")
	}
	if fi.Size() > MaxFileSize {
		return skip("larger than 1 MB; not read")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return skip("can't be read")
	}
	if len(data) > MaxFileSize {
		return skip("larger than 1 MB; not read")
	}
	if bytes.Count(data, []byte{'\n'}) > MaxLines {
		return skip("more than 10,000 lines; not read")
	}
	return File{Path: path, Real: real, First: path, Mode: fi.Mode(), Data: data}, OK
}
