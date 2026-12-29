package text

import (
	"strings"
	"testing"
	"unicode"
)

func TestCleanEscapesControlCharacters(t *testing.T) {
	cases := map[string]string{
		"plain.pem":                  "plain.pem",
		"naïve-ключ-鍵.pem":           "naïve-ключ-鍵.pem",
		"red\x1b[31m.pem":            `red\x1b[31m.pem`,
		"bell\x07":                   `bell\x07`,
		"two\nlines":                 `two\x0alines`,
		"carriage\rreturn":           `carriage\x0dreturn`,
		"tab\there":                  `tab\x09here`,
		"delete\x7f":                 `delete\x7f`,
		"csi\u009b31m":               `csi\u{9b}31m`,
		"right-to-left\u202egnp.exe": `right-to-left\u{202e}gnp.exe`,
		"zero\u200bwidth":            `zero\u{200b}width`,
		"bad\xff\xfeutf8":            `bad\xff\xfeutf8`,
		"<script>alert(1)</script>":  "<script>alert(1)</script>",
	}
	for in, want := range cases {
		got := Clean(in)
		if got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Errorf("Clean(%q) still holds control character %U", in, r)
			}
		}
	}
}

func TestPathShortensHome(t *testing.T) {
	cases := []struct{ home, path, want string }{
		{"/home/a", "/home/a/.ssh/id", "~/.ssh/id"},
		{"/home/a", "/home/a", "~"},
		{"/home/a", "/home/ab/.ssh/id", "/home/ab/.ssh/id"},
		{"/home/a", "/etc/ssh/key", "/etc/ssh/key"},
		{"", "/home/a/.ssh/id", "/home/a/.ssh/id"},
		{"/home/a", "/home/a/.ssh/x\x1b[2J", `~/.ssh/x\x1b[2J`},
	}
	for _, c := range cases {
		if got := Path(c.home, c.path); got != c.want {
			t.Errorf("Path(%q, %q) = %q, want %q", c.home, c.path, got, c.want)
		}
	}
	if strings.Contains(Path("/h", "/h/a\nb"), "\n") {
		t.Error("a line break in a path was printed")
	}
}
