package scan_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/testhome"
)

func reader(h *testhome.Home, confined bool) *scan.Reader {
	return scan.NewReader(scan.Home{Dir: h.Dir, Env: map[string]string{}, Confined: confined})
}

func wantProblem(t *testing.T, r *scan.Reader, path, reason string) {
	t.Helper()
	for _, p := range r.Problems() {
		if p.Path == path && strings.Contains(p.Reason, reason) {
			return
		}
	}
	t.Errorf("no problem recorded for %s with %q; got %v", path, reason, r.Problems())
}

func TestReadRegularFile(t *testing.T) {
	h := testhome.New(t)
	path := h.WriteMode(".ssh/config", []byte("Host a\n"), 0o640)
	r := reader(h, true)
	f, status := r.Read(path)
	if status != scan.OK || string(f.Data) != "Host a\n" || f.Mode.Perm() != 0o640 {
		t.Errorf("status=%v data=%q mode=%v", status, f.Data, f.Mode)
	}
	if len(r.Problems()) != 0 {
		t.Errorf("problems: %v", r.Problems())
	}
}

// Never open a named pipe: reading one would hang the scan.
func TestNamedPipeIsNotOpened(t *testing.T) {
	h := testhome.New(t)
	path := h.Fifo(".ssh/pipe")
	r := reader(h, true)
	if _, status := r.Read(path); status != scan.Skipped {
		t.Errorf("status=%v, want skipped", status)
	}
	wantProblem(t, r, path, "not a regular file")
}

// Follow links, but read each real file once.
func TestRealFileIsReadOnce(t *testing.T) {
	h := testhome.New(t)
	real := h.Write(".ssh/id", []byte("x\n"))
	link := h.Symlink(real, ".ssh/link")
	relative := h.Symlink("id", ".ssh/relative")
	r := reader(h, true)

	if _, status := r.Read(link); status != scan.OK {
		t.Fatalf("first read through the link: status=%v", status)
	}
	for _, path := range []string{real, relative} {
		f, status := r.Read(path)
		if status != scan.Duplicate || f.First != link {
			t.Errorf("%s: status=%v first=%q, want a duplicate of %q", path, status, f.First, link)
		}
		if f.Data != nil {
			t.Errorf("%s: a duplicate must carry no data", path)
		}
	}
}

func TestBrokenLinksBecomeProblems(t *testing.T) {
	h := testhome.New(t)
	dangling := h.Symlink(h.Path(".ssh/nothing-here"), ".ssh/dangling")
	h.Symlink("loop-b", ".ssh/loop-a")
	loop := h.Symlink("loop-a", ".ssh/loop-b")
	r := reader(h, true)

	for _, path := range []string{dangling, loop} {
		if _, status := r.Read(path); status != scan.Skipped {
			t.Errorf("%s: status=%v, want skipped", path, status)
		}
	}
	wantProblem(t, r, dangling, "leads nowhere")
	wantProblem(t, r, loop, "leads nowhere")
}

func TestLimits(t *testing.T) {
	h := testhome.New(t)
	atLimit := h.Write(".ssh/at-limit", bytes.Repeat([]byte("a"), scan.MaxFileSize))
	tooBig := h.Write(".ssh/too-big", bytes.Repeat([]byte("a"), scan.MaxFileSize+1))
	manyLines := h.Write(".ssh/many-lines", bytes.Repeat([]byte("a\n"), scan.MaxLines+1))
	r := reader(h, true)

	if _, status := r.Read(atLimit); status != scan.OK {
		t.Errorf("a file of exactly 1 MB: status=%v, want ok", status)
	}
	if _, status := r.Read(tooBig); status != scan.Skipped {
		t.Errorf("a file over 1 MB: status=%v, want skipped", status)
	}
	if _, status := r.Read(manyLines); status != scan.Skipped {
		t.Errorf("a file over 10,000 lines: status=%v, want skipped", status)
	}
	wantProblem(t, r, tooBig, "larger than 1 MB")
	wantProblem(t, r, manyLines, "more than 10,000 lines")
}

// A folder that a pattern names and that can't be listed becomes a line
// under "Couldn't check" too.
func TestUnlistableFolderIsNeverSkippedSilently(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the administrator can list every folder")
	}
	h := testhome.New(t)
	dir := h.Mkdir(".ssh/conf.d")
	h.Write(".ssh/conf.d/work", []byte("Host work\n"))
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	r := reader(h, true)
	if matches, _ := r.Glob(filepath.Join(dir, "*")); len(matches) != 0 {
		t.Errorf("matches: %v", matches)
	}
	wantProblem(t, r, dir, "can't be listed")
}

// A file that can't be read becomes a line under "Couldn't check".
func TestUnreadableFileIsNeverSkippedSilently(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the administrator can read every file")
	}
	h := testhome.New(t)
	path := h.WriteMode(".ssh/locked-away", []byte("x\n"), 0o000)
	r := reader(h, true)
	if _, status := r.Read(path); status != scan.Skipped {
		t.Errorf("status=%v, want skipped", status)
	}
	wantProblem(t, r, path, "no permission")
}

func TestDirectoryIsSkippedWithoutAProblem(t *testing.T) {
	h := testhome.New(t)
	dir := h.Mkdir(".ssh/keys")
	link := h.Symlink(dir, ".ssh/keys-link")
	r := reader(h, true)
	for _, path := range []string{dir, link} {
		if _, status := r.Read(path); status != scan.Skipped {
			t.Errorf("%s: status=%v, want skipped", path, status)
		}
	}
	if len(r.Problems()) != 0 {
		t.Errorf("problems: %v", r.Problems())
	}
}

// With --home, nothing outside that directory is read, whatever a link points
// to. Without this, a test could read the real machine.
func TestHomeConfinesReads(t *testing.T) {
	outside := testhome.New(t)
	target := outside.Write("real-secret", []byte("must not be read\n"))
	outsideDir := outside.Mkdir("real-ssh")

	h := testhome.New(t)
	link := h.Symlink(target, ".ssh/escape")
	up := h.Symlink("../../"+"x", ".ssh/up")
	_ = up
	dirLink := h.Symlink(outsideDir, "linked-dir")

	r := reader(h, true)
	if f, status := r.Read(link); status != scan.Skipped || f.Data != nil {
		t.Errorf("a link out of the home directory: status=%v", status)
	}
	wantProblem(t, r, link, "outside the directory given with --home")
	if f, status := r.Read(target); status != scan.Skipped || f.Data != nil {
		t.Errorf("a path outside the home directory: status=%v", status)
	}
	if names := r.List(dirLink); names != nil {
		t.Errorf("listed a directory outside the home directory: %v", names)
	}
	wantProblem(t, r, dirLink, "outside the directory given with --home")

	// Without --home there is no such limit.
	free := reader(h, false)
	if f, status := free.Read(link); status != scan.OK || string(f.Data) != "must not be read\n" {
		t.Errorf("unconfined read through a link: status=%v", status)
	}
}

func TestList(t *testing.T) {
	h := testhome.New(t)
	h.Write(".ssh/b", nil)
	h.Write(".ssh/a", nil)
	h.Mkdir(".ssh/dir")
	h.Symlink("a", ".ssh/link")
	r := reader(h, true)

	if got := strings.Join(r.List(h.Path(".ssh")), ","); got != "a,b,link" {
		t.Errorf("listed %q, want a,b,link", got)
	}
	if names := r.List(h.Path(".aws")); names != nil {
		t.Errorf("listed a missing directory: %v", names)
	}
	if len(r.Problems()) != 0 {
		t.Errorf("a missing directory is not a problem: %v", r.Problems())
	}
	checked := strings.Join(r.Checked(), "|") + " missing: " + strings.Join(r.Missing(), "|")
	if !strings.HasSuffix(strings.Join(r.Checked(), "|"), ".ssh") || !strings.HasSuffix(checked, ".aws") {
		t.Errorf("checked places are %q", checked)
	}
}

// A confined scan gives the same answer whether or not the place a link
// leaves for exists. It never looks there.
func TestConfinedScanNeverLooksOutside(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "credentials"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(target string) string {
		home := t.TempDir()
		if err := os.Symlink(target, filepath.Join(home, ".aws")); err != nil {
			t.Fatal(err)
		}
		r := scan.NewReader(scan.Home{Dir: home, Confined: true})
		var out []string
		_, status := r.ReadKnown(filepath.Join(home, ".aws", "credentials"))
		out = append(out, fmt.Sprint(status, r.Exists(filepath.Join(home, ".aws", "credentials")), r.List(filepath.Join(home, ".aws"))))
		matches, wentOutside := r.Glob(filepath.Join(home, ".aws", "*"))
		out = append(out, fmt.Sprint(matches, wentOutside))
		matches, wentOutside = r.Glob(filepath.Join(home, "*", "credentials"))
		out = append(out, fmt.Sprint(matches, wentOutside))
		for _, p := range r.Problems() {
			out = append(out, strings.TrimPrefix(p.Path, home)+": "+p.Reason)
		}
		out = append(out, fmt.Sprint(len(r.Checked()), len(r.Missing())))
		return strings.Join(out, "\n")
	}
	exists, missing := run(outside), run(filepath.Join(outside, "no-such-folder"))
	if exists != missing {
		t.Errorf("the result depends on what is outside the home directory:\n%s\n--- and ---\n%s", exists, missing)
	}
	if !strings.Contains(exists, "/.aws/credentials: points outside the directory given with --home; not read") || strings.Contains(exists, "true") && !strings.Contains(exists, "[] true") {
		t.Errorf("result:\n%s", exists)
	}
}

// Glob expands patterns in any part of a path, in order, and stays inside.
func TestGlob(t *testing.T) {
	home := t.TempDir()
	for _, rel := range []string{"a/one.conf", "a/two.conf", "a/.hidden.conf", "a/skip.txt", "b/three.conf", "plain"} {
		path := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := scan.NewReader(scan.Home{Dir: home, Confined: true})
	for pattern, want := range map[string]string{
		"a/*.conf":     "a/one.conf a/two.conf",
		"*/*.conf":     "a/one.conf a/two.conf b/three.conf",
		"a/.*.conf":    "a/.hidden.conf",
		"plain":        "plain",
		"a/t?o.conf":   "a/two.conf",
		"a/[ot]*.conf": "a/one.conf a/two.conf",
		"missing/*":    "",
		"a/[":          "",
	} {
		matches, wentOutside := r.Glob(filepath.Join(home, pattern))
		var got []string
		for _, m := range matches {
			got = append(got, strings.TrimPrefix(m, home+"/"))
		}
		if strings.Join(got, " ") != want || wentOutside {
			t.Errorf("Glob(%q) = %v, outside %v; want %q", pattern, got, wentOutside, want)
		}
	}
	if matches, wentOutside := r.Glob("/*"); len(matches) != 0 || !wentOutside {
		t.Errorf("a pattern outside the home directory gave %v, outside %v", matches, wentOutside)
	}
	if matches, _ := r.Glob("relative/*"); len(matches) != 0 {
		t.Errorf("a relative pattern gave %v", matches)
	}
}
