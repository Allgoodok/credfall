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
