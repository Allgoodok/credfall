// Package clean makes names and paths fit to show.
package clean

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text makes a name safe to print. File names and settings can hold terminal
// control codes, so every control character is escaped. So are invisible
// formatting characters, which can reorder or hide text.
func Text(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// Path shortens a path under home to start with ~ and cleans it.
func Path(home, path string) string {
	if home != "" {
		if rel, err := filepath.Rel(home, path); err == nil &&
			rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return "~"
			}
			return Text("~/" + filepath.ToSlash(rel))
		}
	}
	return Text(path)
}
