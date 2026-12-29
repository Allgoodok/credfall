package ini

import (
	"fmt"
	"strings"
	"testing"
)

func isSecret(key string) bool { return strings.Contains(key, "secret") }

func TestParse(t *testing.T) {
	f := Parse([]byte(strings.Join([]string{
		"# comment",
		"; another",
		"orphan = before any section",
		"[default]",
		"Region = eu-west-1   # trailing comment",
		"output: json",
		"my_secret = value-one",
		"s3 =",
		"    max_concurrent_requests = 20",
		"\tmy_secret = indented lines are not settings",
		"",
		"[ profile   spaced  name ]\r",
		"empty =\r",
		"url = https://example.com/a#fragment",
		"not a setting",
		"= no key",
		"[unclosed",
		"lost = after a broken header",
		"[default]",
		"region = us-east-1",
	}, "\n")), isSecret)

	if len(f.Sections) != 2 {
		t.Fatalf("%d sections, want 2", len(f.Sections))
	}
	d := f.Section("default")
	if d == nil || d.Line != 4 {
		t.Fatalf("default section: %+v", d)
	}
	// A section that appears twice is merged, and the later value wins.
	if v := d.Keys["region"]; v.Text != "us-east-1" || v.Line != 20 {
		t.Errorf("region: %+v", v)
	}
	if v := d.Keys["output"]; v.Text != "json" {
		t.Errorf("a colon separates a setting too: %+v", v)
	}
	// A secret is wrapped as it is read, and never kept as text.
	if v := d.Keys["my_secret"]; v.Text != "" || v.Secret.Len() != len("value-one") || v.Line != 7 {
		t.Errorf("my_secret: text %q, length %d, line %d", v.Text, v.Secret.Len(), v.Line)
	}
	if _, ok := d.Keys["max_concurrent_requests"]; ok {
		t.Errorf("an indented line was read as a setting")
	}
	p := f.Section("profile spaced name")
	if p == nil {
		t.Fatalf("section names are not trimmed: %+v", f.Sections[1])
	}
	if v, ok := p.Keys["empty"]; !ok || v.Text != "" {
		t.Errorf("empty: %+v, %v", v, ok)
	}
	if v := p.Keys["url"]; v.Text != "https://example.com/a#fragment" {
		t.Errorf("a # inside a value is not a comment: %q", v.Text)
	}
	if got := fmt.Sprint(f.BadLines); got != "[3 15 16 17 18]" {
		t.Errorf("bad lines %s", got)
	}

	// A file that is indented throughout reads normally. Only a line
	// indented further than the setting above it is a continuation.
	f = Parse([]byte("[a]\n  one = 1\n  my_secret = s\n    nested = x\n  two = 2\n\tthree = 3\n[b]\n    four = 4\n"), isSecret)
	a, b := f.Section("a"), f.Section("b")
	if a == nil || b == nil || len(f.BadLines) != 0 {
		t.Fatalf("sections %+v, bad lines %v", f.Sections, f.BadLines)
	}
	if a.Keys["one"].Text != "1" || a.Keys["two"].Text != "2" || a.Keys["three"].Text != "3" || a.Keys["my_secret"].Secret.Len() != 1 || b.Keys["four"].Text != "4" {
		t.Errorf("an indented file was not read: %+v %+v", a.Keys, b.Keys)
	}
	if _, ok := a.Keys["nested"]; ok {
		t.Errorf("a line indented further than the one above was read as a setting")
	}
	if f.Section("unclosed") != nil || f.Section("missing") != nil {
		t.Errorf("a section that doesn't exist was returned")
	}
}

// The reader never panics, never keeps a secret as text, and reports line
// numbers that exist.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"", "[a]\nk = v\n", "[a\n", "]\n[]\n=\n:\n", "[a]\nmy_secret = x # y\n", "[a]\r\n\tk=v\r\n", "\x00[\xff]\n\x00=\x00",
		"[profile x]\nrole_arn = arn\nsource_profile = x\n", strings.Repeat("[", 100), strings.Repeat("a=b\n", 50),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed := Parse(data, isSecret)
		lines := strings.Count(string(data), "\n") + 1
		for _, bad := range parsed.BadLines {
			if bad < 1 || bad > lines {
				t.Fatalf("bad line %d of %d", bad, lines)
			}
		}
		for _, s := range parsed.Sections {
			if s.Line < 1 || s.Line > lines {
				t.Fatalf("section at line %d of %d", s.Line, lines)
			}
			for key, v := range s.Keys {
				if key != strings.ToLower(key) {
					t.Fatalf("key %q is not lower case", key)
				}
				if isSecret(key) && v.Text != "" {
					t.Fatalf("a secret was kept as text")
				}
				if !isSecret(key) && !v.Secret.IsZero() {
					t.Fatalf("a plain value was wrapped")
				}
			}
		}
		Parse(data, nil)
	})
}
