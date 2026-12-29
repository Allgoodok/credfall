package secret

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// newValue returns a random printable value, so that a leak would show up as
// readable text.
func newValue(t *testing.T) []byte {
	t.Helper()
	raw := make([]byte, 30)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return []byte("tok_" + base64.RawURLEncoding.EncodeToString(raw))
}

// forms returns the ways a value could show up in output.
func forms(value []byte) map[string]string {
	decimal := make([]string, len(value))
	for i, b := range value {
		decimal[i] = strconv.Itoa(int(b))
	}
	return map[string]string{
		"plain":            string(value),
		"a piece":          string(value[8:20]),
		"hexadecimal":      hex.EncodeToString(value),
		"upper-case hex":   strings.ToUpper(hex.EncodeToString(value)),
		"base64":           base64.StdEncoding.EncodeToString(value),
		"URL-safe base64":  base64.RawURLEncoding.EncodeToString(value),
		"URL-encoded":      url.QueryEscape(string(value) + "/+"),
		"decimal bytes":    strings.Join(decimal[:8], " "),
		"decimal, commas":  strings.Join(decimal[:8], ","),
		"decimal, Go form": strings.Join(decimal[:8], ", "),
	}
}

func assertHidden(t *testing.T, where, out string, value []byte) {
	t.Helper()
	for name, form := range forms(value) {
		if name == "URL-encoded" {
			form = strings.TrimSuffix(form, url.QueryEscape("/+"))
		}
		if strings.Contains(out, form) {
			t.Errorf("%s: the value appears in %s form", where, name)
		}
	}
}

type inner struct {
	s    Secret
	name string
}

type outer struct {
	Exported Secret
	in       inner
	ptr      *inner
	list     []Secret
	byName   map[string]Secret
	any      any
}

func TestSecretIsNeverPrinted(t *testing.T) {
	value := newValue(t)
	s := New(value)
	o := outer{
		Exported: s,
		in:       inner{s, "x"},
		ptr:      &inner{s, "y"},
		list:     []Secret{s},
		byName:   map[string]Secret{"k": s},
		any:      s,
	}

	things := map[string]any{
		"a Secret":                         s,
		"a pointer to a Secret":            &s,
		"a struct holding one, unexported": o.in,
		"a struct holding several":         o,
		"a pointer to that struct":         &o,
		"a slice":                          o.list,
		"a map":                            o.byName,
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%c", "%U", "%e", "%p", "%T", "%10v", "% x"}
	for name, thing := range things {
		for _, verb := range verbs {
			assertHidden(t, name+" with "+verb, fmt.Sprintf(verb, thing), value)
		}
		assertHidden(t, name+" with Sprint", fmt.Sprint(thing), value)
		assertHidden(t, name+" with Sprintln", fmt.Sprintln(thing), value)
		assertHidden(t, name+" in an error", fmt.Errorf("failed: %v", thing).Error(), value)

		js, err := json.Marshal(thing)
		if err != nil {
			t.Fatalf("%s: JSON: %v", name, err)
		}
		assertHidden(t, name+" as JSON", string(js), value)

		var logged bytes.Buffer
		slog.New(slog.NewTextHandler(&logged, nil)).Info("event", "thing", thing)
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("event", "thing", thing)
		assertHidden(t, name+" in a log", logged.String(), value)
	}

	if got := fmt.Sprintf("%v", s); got != hidden {
		t.Errorf("a Secret prints as %q, want %q", got, hidden)
	}
	if js, _ := json.Marshal(s); string(js) != `"[hidden]"` {
		t.Errorf("a Secret is %s in JSON", js)
	}
	if txt, _ := s.MarshalText(); string(txt) != hidden {
		t.Errorf("a Secret is %q as text", txt)
	}
}

func TestSecretKeepsItsOwnCopy(t *testing.T) {
	value := newValue(t)
	original := append([]byte(nil), value...)
	s := New(value)

	value[0] ^= 0xff
	if !bytes.Equal(s.Reveal(), original) {
		t.Error("changing the input changed the Secret")
	}
	revealed := s.Reveal()
	revealed[0] ^= 0xff
	if !bytes.Equal(s.Reveal(), original) {
		t.Error("changing a revealed copy changed the Secret")
	}
}

func TestSecretEqualAndPrefix(t *testing.T) {
	a, b := New([]byte("ghp_one")), New([]byte("ghp_two"))
	if !a.Equal(New([]byte("ghp_one"))) || a.Equal(b) {
		t.Error("Equal is wrong")
	}
	if !a.HasPrefix("ghp_") || a.HasPrefix("gho_") || a.HasPrefix("ghp_one_and_more") {
		t.Error("HasPrefix is wrong")
	}
	if a.Len() != 7 || a.IsZero() {
		t.Error("Len or IsZero is wrong")
	}

	var zero Secret
	if !zero.IsZero() || zero.Len() != 0 || len(zero.Reveal()) != 0 || !zero.Equal(Secret{}) {
		t.Error("the zero Secret misbehaves")
	}
	if got := fmt.Sprint(zero); got != hidden {
		t.Errorf("the zero Secret prints as %q", got)
	}
}

// naive is the layout HANDOVER.md first proposed: the bytes in a plain field.
// It has the same methods as Secret.
type naive struct{ v []byte }

func (naive) String() string               { return hidden }
func (naive) GoString() string             { return hidden }
func (naive) Format(f fmt.State, _ rune)   { fmt.Fprint(f, hidden) }
func (naive) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden + `"`), nil }

// TestPlainFieldLayoutLeaks shows why Secret keeps its bytes behind a
// function, and proves that the checks above can catch a leak. When a value
// sits in an unexported field of another struct, fmt reaches it by reflection
// and does not call its methods.
func TestPlainFieldLayoutLeaks(t *testing.T) {
	value := newValue(t)
	holder := struct{ n naive }{naive{value}}

	// The verbs are variables so that go vet, which knows better, lets them by.
	asString, asValue := "%s", "%v"
	if got := fmt.Sprintf(asString, holder); !strings.Contains(got, string(value)) {
		t.Errorf("expected the plain layout to print its value with %%s, got %q", got)
	}
	decimal := forms(value)["decimal bytes"]
	if got := fmt.Sprintf(asValue, holder); !strings.Contains(got, decimal) {
		t.Errorf("expected the plain layout to print its bytes with %%v, got %q", got)
	}

	// The same holder with a real Secret prints nothing of the value.
	safe := struct{ s Secret }{New(value)}
	for _, verb := range []string{"%s", "%v", "%+v", "%x"} {
		assertHidden(t, "a Secret in an unexported field with "+verb, fmt.Sprintf(verb, safe), value)
	}
}
