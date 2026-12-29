// Package ini reads the small part of the INI format that AWS files use.
//
// It is written here, and not taken from a library, because few features are
// needed and nothing in a file may ever be run or expanded.
package ini

import (
	"strings"

	"github.com/Allgoodok/credfall/internal/secret"
)

// Value is one setting. A setting that holds a secret has Secret set and
// Text empty, so the value is wrapped the moment it is read.
type Value struct {
	Text   string
	Secret secret.Secret
	Line   int
}

// Section is one [section] of a file.
type Section struct {
	Name string
	Line int
	Keys map[string]Value
}

// File is a parsed file.
type File struct {
	Sections []*Section
	// BadLines are lines that are not valid settings. Only their numbers
	// are kept, never their content.
	BadLines []int
}

// Section returns the section with the given name, or nil.
func (f *File) Section(name string) *Section {
	for _, s := range f.Sections {
		if s.Name == name {
			return s
		}
	}
	return nil
}

// Parse reads data. isSecret says which keys hold secrets. Keys are lower
// case. A section that appears twice is merged, and a later value replaces
// an earlier one.
func Parse(data []byte, isSecret func(key string) bool) *File {
	f := &File{}
	var cur *Section
	// As in Python's configparser, which the AWS CLI uses: an indented line
	// continues the setting above it only if it is indented further than
	// that setting. A file that is indented throughout reads normally.
	haveKey, indent := false, 0
	for i, raw := range strings.Split(string(data), "\n") {
		line := i + 1
		raw = strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		lead := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if cur != nil && haveKey && lead > indent {
			// A continuation, as in nested settings for a service. None
			// of them matter here.
			continue
		}
		indent = lead
		if trimmed[0] == '[' {
			end := strings.IndexByte(trimmed, ']')
			haveKey = false
			if end < 0 {
				f.BadLines = append(f.BadLines, line)
				cur = nil
				continue
			}
			name := strings.Join(strings.Fields(trimmed[1:end]), " ")
			if cur = f.Section(name); cur == nil {
				cur = &Section{Name: name, Line: line, Keys: map[string]Value{}}
				f.Sections = append(f.Sections, cur)
			}
			continue
		}
		sep := strings.IndexAny(trimmed, "=:")
		if sep <= 0 || cur == nil {
			f.BadLines = append(f.BadLines, line)
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:sep]))
		value := strings.TrimSpace(trimmed[sep+1:])
		// A comment may follow a value after white space.
		for _, mark := range []string{" #", " ;", "\t#", "\t;"} {
			if at := strings.Index(value, mark); at >= 0 {
				value = strings.TrimSpace(value[:at])
			}
		}
		v := Value{Line: line}
		if isSecret != nil && isSecret(key) {
			v.Secret = secret.New([]byte(value))
		} else {
			v.Text = value
		}
		cur.Keys[key] = v
		haveKey = true
	}
	return f
}
