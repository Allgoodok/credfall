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
	known    map[Problem]bool
	checked  []string
	missing  []string
	subdirs  map[string][]string
}

// NewReader returns a Reader for home.
func NewReader(home Home) *Reader {
	root := home.Dir
	if real, err := filepath.EvalSymlinks(home.Dir); err == nil {
		root = real
	}
	return &Reader{home: home, root: root, seen: map[string]string{}, known: map[Problem]bool{}, subdirs: map[string][]string{}}
}

// Home returns the home the Reader was made for.
func (r *Reader) Home() Home { return r.home }

// Problems returns everything that could not be checked, in order.
func (r *Reader) Problems() []Problem { return r.problems }

// Checked returns the standard places that exist and were looked at.
func (r *Reader) Checked() []string { return r.checked }

// Missing returns the standard places that don't exist on this machine.
func (r *Reader) Missing() []string { return r.missing }

// AddProblem records something that could not be checked. The same problem
// is recorded once, however often it is met.
func (r *Reader) AddProblem(path string, line int, reason string) {
	p := Problem{Path: path, Line: line, Reason: reason}
	if r.known[p] {
		return
	}
	r.known[p] = true
	r.problems = append(r.problems, p)
}

// under returns path relative to dir, if path is dir or inside it.
func under(dir, path string) (string, bool) {
	rel, err := filepath.Rel(dir, filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

// inHome returns path relative to the home directory, if it is inside it as
// written. The home directory may itself be reached through a link, so both
// of its names count.
func (r *Reader) inHome(path string) (string, bool) {
	if rel, ok := under(r.home.Dir, path); ok {
		return rel, true
	}
	return under(r.root, path)
}

// Allowed reports whether path, as written, is inside the home directory
// when the scan is confined to it. It doesn't touch the file system.
func (r *Reader) Allowed(path string) bool {
	if !r.home.Confined {
		return true
	}
	_, ok := r.inHome(path)
	return ok
}

const reasonOutside = "points outside the directory given with --home; not read"

// place says what was found at a path.
type place int

const (
	found place = iota
	absent
	dangling // a link whose target doesn't exist
	outside  // outside the directory given with --home
	denied
	failed
)

// maxLinks is how many links are followed to reach one file.
const maxLinks = 40

// locate follows the links in path and returns the real path.
//
// In a confined scan it never looks at anything outside the home directory.
// It walks the path one part at a time and reads each link itself, so a link
// that leaves the home directory is refused before its target is touched.
// Whether that target exists therefore can't change the result.
func (r *Reader) locate(path string) (string, place) {
	if !r.home.Confined {
		real, err := filepath.EvalSymlinks(path)
		switch {
		case err == nil:
			return real, found
		case errors.Is(err, fs.ErrPermission):
			return "", denied
		case errors.Is(err, fs.ErrNotExist):
			if li, lerr := os.Lstat(path); lerr == nil && li.Mode()&fs.ModeSymlink != 0 {
				return "", dangling
			}
			return "", absent
		}
		return "", failed
	}

	rel, ok := r.inHome(path)
	if !ok {
		return "", outside
	}
	cur, parts, links := r.root, splitPath(rel), 0
	for len(parts) > 0 {
		next := filepath.Join(cur, parts[0])
		li, err := os.Lstat(next)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrPermission):
			return "", denied
		case errors.Is(err, fs.ErrNotExist):
			if links > 0 {
				return "", dangling
			}
			return "", absent
		default:
			return "", failed
		}
		if li.Mode()&fs.ModeSymlink == 0 {
			cur, parts = next, parts[1:]
			continue
		}
		if links++; links > maxLinks {
			// Links that lead back to each other.
			return "", dangling
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", failed
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cur, target)
		}
		rel, ok := r.inHome(target)
		if !ok {
			return "", outside
		}
		cur, parts = r.root, append(splitPath(rel), parts[1:]...)
	}
	return cur, found
}

func splitPath(rel string) []string {
	var parts []string
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

// resolve is locate, recording a problem when the path can't be used.
func (r *Reader) resolve(path string) (string, bool) {
	real, where := r.locate(path)
	reason := ""
	switch where {
	case found:
		return real, true
	case absent:
		reason = "doesn't exist"
	case dangling:
		reason = "is a link that leads nowhere"
	case outside:
		reason = reasonOutside
	case denied:
		reason = "no permission to read"
	default:
		reason = "can't be opened"
	}
	r.AddProblem(path, 0, reason)
	return "", false
}

// Exists reports whether something is at path, without opening it.
func (r *Reader) Exists(path string) bool {
	_, where := r.locate(path)
	return where == found
}

// List returns the names of the entries in dir that are not directories, in
// order. A directory that doesn't exist is not a problem.
func (r *Reader) List(dir string) []string {
	if _, where := r.locate(dir); where == absent {
		r.missing = append(r.missing, dir)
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
	var names, dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		} else {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	sort.Strings(dirs)
	r.subdirs[dir] = dirs
	return names
}

// Subdirs returns the names of the directories inside dir, after List(dir).
func (r *Reader) Subdirs(dir string) []string { return r.subdirs[dir] }

// MaxMatches is the most paths one pattern may expand to.
const MaxMatches = 1000

func hasMeta(part string) bool { return strings.ContainsAny(part, "*?[") }

// Glob expands a pattern that may use *, ? and [...] in any part of its
// path. The paths come back as written, not with links followed. The second
// result is true if part of the pattern led outside the home directory of a
// confined scan. Nothing there is listed.
func (r *Reader) Glob(pattern string) (matches []string, wentOutside bool) {
	if !filepath.IsAbs(pattern) {
		return nil, false
	}
	var expand func(base string, parts []string)
	expand = func(base string, parts []string) {
		for len(parts) > 0 && !hasMeta(parts[0]) {
			base, parts = filepath.Join(base, parts[0]), parts[1:]
		}
		real, where := r.locate(base)
		switch {
		case where == outside:
			wentOutside = true
			return
		case where != found:
			return
		case len(parts) == 0:
			if len(matches) < MaxMatches {
				matches = append(matches, base)
			}
			return
		}
		entries, err := os.ReadDir(real)
		if err != nil {
			// A folder that can't be listed may hold files the pattern
			// names. A file where a folder was expected holds none.
			if errors.Is(err, fs.ErrPermission) {
				r.AddProblem(base, 0, "a folder that can't be listed: no permission")
			}
			return
		}
		for _, e := range entries {
			name := e.Name()
			// As in the shell, * doesn't match a name that starts with a dot.
			if strings.HasPrefix(name, ".") && !strings.HasPrefix(parts[0], ".") {
				continue
			}
			if ok, err := filepath.Match(parts[0], name); err != nil || !ok {
				continue
			}
			if len(matches) >= MaxMatches {
				return
			}
			expand(filepath.Join(base, name), parts[1:])
		}
	}
	expand(string(filepath.Separator), splitPath(pattern))
	return matches, wentOutside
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

// ReadKnown reads a file at a standard location. A file that doesn't exist
// is not a problem: it is noted as absent.
func (r *Reader) ReadKnown(path string) (File, Status) {
	if _, where := r.locate(path); where == absent {
		r.missing = append(r.missing, path)
		return File{Path: path}, Skipped
	}
	f, status := r.Read(path)
	if status != Skipped {
		r.checked = append(r.checked, path)
	}
	return f, status
}
