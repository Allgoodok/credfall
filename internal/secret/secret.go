// Package secret wraps secret values so that they cannot be printed, logged
// or serialised by accident.
package secret

import (
	"crypto/subtle"
	"fmt"
	"io"
)

const hidden = "[hidden]"

// Secret holds one secret value.
//
// The bytes sit behind a function and not in a field. When a struct is printed
// with fmt, values in unexported fields are reached by reflection and their
// methods are not called. A []byte field would then be printed in full. A
// function is printed as an address.
//
// A Secret cannot be compared with ==. Use Equal.
type Secret struct{ get func() []byte }

// New copies v into a new Secret.
func New(v []byte) Secret {
	c := make([]byte, len(v))
	copy(c, v)
	return Secret{get: func() []byte { return c }}
}

func (s Secret) bytes() []byte {
	if s.get == nil {
		return nil
	}
	return s.get()
}

// IsZero reports whether the Secret holds no value.
func (s Secret) IsZero() bool { return len(s.bytes()) == 0 }

// Len returns the length of the value in bytes.
func (s Secret) Len() int { return len(s.bytes()) }

// Equal compares two secrets in constant time.
func (s Secret) Equal(o Secret) bool {
	return subtle.ConstantTimeCompare(s.bytes(), o.bytes()) == 1
}

// HasPrefix reports whether the value starts with prefix. Prefixes such as
// "ghp_" identify the kind of a token and are not secret themselves.
func (s Secret) HasPrefix(prefix string) bool {
	b := s.bytes()
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix
}

// Reveal returns a copy of the value.
//
// It may be called only from internal/online. A test enforces this.
func (s Secret) Reveal() []byte {
	b := s.bytes()
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

func (Secret) String() string   { return hidden }
func (Secret) GoString() string { return hidden }

// Format covers every fmt verb, including %x and %q.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// UnmarshalText lets a Secret be read straight out of JSON or YAML, so the
// value is wrapped the moment it is decoded.
func (s *Secret) UnmarshalText(text []byte) error {
	*s = New(text)
	return nil
}

// HasSuffix reports whether the value ends with suffix.
func (s Secret) HasSuffix(suffix string) bool {
	b := s.bytes()
	return len(b) >= len(suffix) && string(b[len(b)-len(suffix):]) == suffix
}

// IsHex reports whether the value is exactly n hexadecimal digits.
func (s Secret) IsHex(n int) bool {
	b := s.bytes()
	if len(b) != n {
		return false
	}
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// IsPlaceholder reports whether the value is a stand-in and not a real
// secret: a documentation example, a template variable or filler text.
func (s Secret) IsPlaceholder() bool {
	return IsPlaceholder(string(s.bytes()))
}

var fillerWords = map[string]bool{
	"changeme": true, "change_me": true, "change-me": true, "placeholder": true,
	"redacted": true, "todo": true, "none": true, "null": true, "secret": true,
	"password": true, "token": true, "example": true,
}

// IsPlaceholder is the rule behind Secret.IsPlaceholder, for values that are
// not secret, such as key IDs.
func IsPlaceholder(v string) bool {
	v = trimSpace(v)
	if v == "" {
		return true
	}
	lower := toLower(v)
	switch {
	case fillerWords[lower]:
		return true
	case contains(v, "EXAMPLE"): // AWS documentation keys end in EXAMPLE
		return true
	case v[0] == '<' && v[len(v)-1] == '>':
		return true
	case v[0] == '$' || contains(v, "${") || contains(v, "{{") || contains(v, "%("):
		return true
	case hasPrefix(lower, "your_") || hasPrefix(lower, "your-") || hasPrefix(lower, "my_") || hasPrefix(lower, "insert"):
		return true
	}
	// Filler made of one repeated character, or only of x, * and dots.
	filler := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != v[0] && c != 'x' && c != 'X' && c != '*' && c != '.' {
			filler = false
			break
		}
	}
	if filler && (len(v) < 12 || v[0] == 'x' || v[0] == 'X' || v[0] == '*' || v[0] == '.') {
		return true
	}
	same := true
	for i := 1; i < len(v); i++ {
		if v[i] != v[0] {
			same = false
			break
		}
	}
	return same
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// TrimPrefix returns the value without prefix, as a new Secret. It is used to
// tell a real token from a placeholder such as "ghp_xxxx".
func (s Secret) TrimPrefix(prefix string) Secret {
	if !s.HasPrefix(prefix) {
		return s
	}
	return New(s.bytes()[len(prefix):])
}
