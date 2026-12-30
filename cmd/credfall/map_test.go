package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/demo"
	"github.com/Allgoodok/credfall/internal/render/web"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// No test starts a real browser. A test that wants to see the browser
// being asked for puts its own function here for as long as it runs.
func init() {
	openBrowser = func(string) error { return errors.New("tests start no browser") }
}

// output collects what a command prints while it is still running.
type output struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// picture is what "map" or "demo" printed and served.
type picture struct {
	code           int
	stdout, stderr string
	// files holds the page and the three files it loads, by path.
	files map[string]string
}

// all returns everything a command let out: what it printed, and what it
// served.
func (p picture) all() string {
	out := p.stdout + p.stderr
	for _, path := range []string{"/", "/page.js", "/page.css", "/data.json"} {
		out += p.files[path]
	}
	return out
}

var addressForm = regexp.MustCompile(`http://127\.0\.0\.1:[0-9]+/\?t=[0-9a-f]{64}`)

// folderForm is the address the browser ends at: no token in it.
var folderForm = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+/[0-9a-f]{32}/$`)

// browse runs "map" or "demo" the way main does, fetches the page the way a
// browser does, then stops the command as Ctrl-C does.
//
// The address comes from what the command prints, or from the function that
// stands in for the browser when browser is true.
func browse(t *testing.T, env map[string]string, browser bool, args ...string) picture {
	t.Helper()
	noOpen := false
	for _, a := range args {
		noOpen = noOpen || a == "--no-open"
	}
	if !noOpen && !browser {
		t.Fatalf("credfall %v would start a browser", args)
	}
	opened := make(chan string, 1)
	if browser {
		old := openBrowser
		openBrowser = func(address string) error {
			opened <- address
			return nil
		}
		defer func() { openBrowser = old }()
	}

	var out, errOut output
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runContext(ctx, args, env, &out, &errOut) }()

	p := picture{files: map[string]string{}}
	address := ""
	deadline := time.After(20 * time.Second)
	for address == "" {
		select {
		case address = <-opened:
		case p.code = <-done:
			// It ended without serving: wrong usage, or a failure.
			p.stdout, p.stderr = out.String(), errOut.String()
			return p
		case <-deadline:
			t.Fatalf("credfall %v printed no address:\n%s%s", args, out.String(), errOut.String())
		case <-time.After(5 * time.Millisecond):
			if !browser {
				address = addressForm.FindString(out.String())
			}
		}
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	// The address with the token leads on to the page, in a folder with a
	// random name. The page names its files without a folder, so they are
	// fetched from beside it, as a browser does.
	var folder *url.URL
	for _, path := range []string{"/", "/page.js", "/page.css", "/data.json"} {
		from := address
		if path != "/" {
			from = folder.ResolveReference(&url.URL{Path: path[1:]}).String()
		}
		resp, err := client.Get(from)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d, error %v", path, resp.StatusCode, err)
		}
		if path == "/" {
			folder = resp.Request.URL
			if !folderForm.MatchString(folder.String()) {
				t.Fatalf("the page is at %s, which isn't a clean address", folder)
			}
		}
		p.files[path] = string(body)
	}
	for _, name := range []string{`href="page.css"`, `src="page.js"`} {
		if !strings.Contains(p.files["/"], name) {
			t.Errorf("the page lacks %s", name)
		}
	}

	cancel()
	select {
	case p.code = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("credfall %v didn't stop", args)
	}
	p.stdout, p.stderr = out.String(), errOut.String()
	return p
}

// page is the part of the page's data that these tests read.
type page struct {
	Headline string `json:"headline"`
	Subline  string `json:"subline"`
	Banner   string `json:"banner"`
	Best     string `json:"best"`
	Footer   string `json:"footer"`
	Nodes    []struct {
		ID    string   `json:"id"`
		Label string   `json:"label"`
		About []string `json:"about"`
	} `json:"nodes"`
	Cuts map[string]struct {
		Falls []string `json:"falls"`
		Says  string   `json:"says"`
	} `json:"cuts"`
}

func pageOf(t *testing.T, p picture) page {
	t.Helper()
	var doc page
	if err := json.Unmarshal([]byte(p.files["/data.json"]), &doc); err != nil {
		t.Fatalf("the page's data can't be read: %v", err)
	}
	return doc
}

// "map" scans, and serves the picture of what "scan" prints.
func TestMapOfAcme(t *testing.T) {
	a := testhome.NewAcme(t)
	before := a.Hash()
	p := browse(t, map[string]string{}, false, "map", "--no-open", "--home", a.Dir)
	if p.code != exitOK || p.stderr != "" {
		t.Fatalf("exit %d, stderr %q", p.code, p.stderr)
	}
	if a.Hash() != before {
		t.Error("map changed the home directory")
	}
	// It prints the address and how to stop, and no result.
	want := "The picture is at:\n\n  ADDRESS\n\nThe address works once, and only from this laptop.\nPress Ctrl-C to stop. It stops by itself after 10 minutes without use.\nStopped.\n"
	if got := addressForm.ReplaceAllString(p.stdout, "ADDRESS"); got != want {
		t.Errorf("map printed:\n%s", got)
	}

	doc := pageOf(t, p)
	if doc.Headline != "4 keys. At least 12 things fall." || doc.Subline != "Cut one and at least 7 are protected." || doc.Best != "aws-key-1" || doc.Banner != "" {
		t.Errorf("header %q / %q, best %q, banner %q", doc.Headline, doc.Subline, doc.Best, doc.Banner)
	}
	masked := a.KeyID[:4] + "…" + a.KeyID[len(a.KeyID)-4:]
	if len(doc.Nodes) != 19 || doc.Nodes[1].Label != "AWS key "+masked+`, profile "ci"` {
		t.Errorf("%d nodes, the first key is %q", len(doc.Nodes), doc.Nodes[1].Label)
	}
	// "Cut this" fades the seven things the best cut protects, and the
	// identity between them.
	if got := doc.Cuts["aws-key-1"]; len(got.Falls) != 8 || got.Says != "AWS key "+masked+`, profile "ci". Without it, at least 7 of the 12 things can't be reached.` {
		t.Errorf("the best cut fades %d nodes and says %q", len(got.Falls), got.Says)
	}
	if strings.Contains(p.all(), a.KeyID) {
		t.Error("the whole key ID was let out")
	}
	for _, secret := range a.Secrets {
		if strings.Contains(p.all(), secret) {
			t.Error("a secret was let out")
		}
	}
	// Everything printed and served, without the fingerprints: they are
	// random letters, which now and then spell a word.
	if strings.Contains(strings.ToLower(regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`).ReplaceAllString(p.all(), "")), "safe") {
		t.Error("the picture must never say the user is safe")
	}

	// With --share the picture has the same shape and no real name.
	shared := browse(t, map[string]string{}, false, "map", "--share", "--no-open", "--home", a.Dir)
	sdoc := pageOf(t, shared)
	if sdoc.Headline != doc.Headline || sdoc.Subline != doc.Subline || sdoc.Best != doc.Best || len(sdoc.Nodes) != len(doc.Nodes) {
		t.Errorf("the shared picture differs: %q / %q, best %q, %d nodes", sdoc.Headline, sdoc.Subline, sdoc.Best, len(sdoc.Nodes))
	}
	if sdoc.Footer != "credfall, names replaced. "+web.FooterLocal {
		t.Errorf("the shared footer is %q", sdoc.Footer)
	}
	for _, name := range []string{"Deploy", "StagingAdmin", "LogReader", "acme", "bastion", "example.com", "build_key", "1111", "3333", masked[5:], a.Unlocked.Fingerprint, a.Locked.Fingerprint} {
		if strings.Contains(shared.files["/data.json"], name) {
			t.Errorf("the shared picture holds %q", name)
		}
	}
}

// "demo" shows the invented company as text and as the picture. It reads
// nothing: not the home directory, and not the environment.
func TestDemo(t *testing.T) {
	// A home directory with a key in it, which the demo must leave alone.
	k := testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/id_ed25519", k.OpenSSH(t))
	h.Write(".aws/credentials", []byte("[zebra]\naws_access_key_id = "+testhome.AWSKeyID(t, "AKIA", testhome.AcmeAccount)+"\naws_secret_access_key = "+testhome.AWSSecret(t)+"\n"))
	before := h.Hash()

	env := map[string]string{"HOME": h.Dir, "AWS_ACCESS_KEY_ID": testhome.AWSKeyID(t, "AKIA", testhome.AcmeStagingAccount), "AWS_SECRET_ACCESS_KEY": testhome.AWSSecret(t), "AWS_PROFILE": "zebra"}
	p := browse(t, env, false, "demo", "--no-open")
	if p.code != exitOK || p.stderr != "" {
		t.Fatalf("exit %d, stderr %q", p.code, p.stderr)
	}
	if h.Hash() != before {
		t.Error("demo changed the home directory")
	}
	if strings.Contains(p.all(), "zebra") || strings.Contains(p.all(), k.Fingerprint) || strings.Contains(p.all(), "AWS_ACCESS_KEY_ID") {
		t.Error("the demo shows something from this home directory or environment")
	}

	// The text is the result worked out by hand for Acme, with the demo's
	// fixed key ID and fingerprints, under a line that says it is a demo.
	text := strings.NewReplacer("KEYID", demo.KeyID, "UNLOCKED", demo.Unlocked, "LOCKED", demo.Locked).Replace(acmeText)
	want := web.DemoBanner + "\n\n" + text + "\nThe picture is at:\n\n  ADDRESS\n\nThe address works once, and only from this laptop.\nPress Ctrl-C to stop. It stops by itself after 10 minutes without use.\nStopped.\n"
	diff(t, addressForm.ReplaceAllString(p.stdout, "ADDRESS"), want)

	// The picture is the same result.
	doc := pageOf(t, p)
	if doc.Headline != "4 keys. At least 12 things fall." || doc.Subline != "Cut one and at least 7 are protected." || doc.Best != "aws-key-1" || doc.Banner != web.DemoBanner {
		t.Errorf("header %q / %q, best %q, banner %q", doc.Headline, doc.Subline, doc.Best, doc.Banner)
	}
	data, err := web.Data(demo.Report(), web.Options{Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.files["/data.json"] != string(data) {
		t.Error("the demo serves something other than the demo's data")
	}

	// The same with no home directory at all.
	if p := browse(t, map[string]string{}, false, "demo", "--no-open"); p.code != exitOK || p.files["/data.json"] != string(data) {
		t.Errorf("with an empty environment: exit %d", p.code)
	}
}

// Without --no-open the browser is asked to show the address, and the
// address is not printed. If no browser can be started, it is printed.
func TestTheBrowserIsOpened(t *testing.T) {
	p := browse(t, map[string]string{}, true, "demo")
	if p.code != exitOK {
		t.Fatalf("exit %d: %s", p.code, p.stderr)
	}
	if !strings.Contains(p.stdout, "The picture is open in your browser, served from this laptop to this laptop only.\nIf no page appeared, stop this and run it again with --no-open.\nPress Ctrl-C to stop.") {
		t.Errorf("demo printed:\n%s", p.stdout)
	}
	if addressForm.MatchString(p.stdout) || strings.Contains(p.stdout, "?t=") {
		t.Error("the address was printed although the browser was opened")
	}
	if !strings.Contains(p.files["/"], "<title>credfall</title>") {
		t.Error("the address given to the browser doesn't serve the page")
	}

	// The opener that the tests install by default fails, as on a machine
	// with no browser.
	p = browse(t, map[string]string{}, false, "demo", "--no-open")
	if !addressForm.MatchString(p.stdout) {
		t.Errorf("no address was printed:\n%s", p.stdout)
	}
	var out, errOut output
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runContext(ctx, []string{"demo"}, map[string]string{}, &out, &errOut) }()
	for i := 0; i < 2000 && !addressForm.MatchString(out.String()); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !addressForm.MatchString(out.String()) {
		t.Errorf("no browser could be started, and no address was printed:\n%s", out.String())
	}
}

// A picture that is stopped before it is shown starts no browser. A scan
// takes no notice of the context at all: Ctrl-C ends it at once, as it ends
// any program, because only the picture asks to be told of it.
func TestAStoppedPictureOpensNoBrowser(t *testing.T) {
	old := openBrowser
	defer func() { openBrowser = old }()
	calls := 0
	openBrowser = func(string) error {
		calls++
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var out, errOut output
	if code := runContext(ctx, []string{"demo"}, map[string]string{}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if calls != 0 {
		t.Error("a browser was started for a picture that had been stopped")
	}
	if !strings.HasSuffix(out.String(), "Stopped.\n") {
		t.Errorf("demo printed:\n%s", out.String())
	}

	a := testhome.NewAcme(t)
	var scanned, scanErr output
	if code := runContext(ctx, []string{"scan", "--home", a.Dir}, map[string]string{}, &scanned, &scanErr); code != exitOK || !strings.Contains(scanned.String(), "CUT THIS FIRST") {
		t.Errorf("scan: exit %d:\n%s%s", code, scanned.String(), scanErr.String())
	}
}

// The server stops by itself when nobody asks for the picture.
func TestThePictureStopsWhenIdle(t *testing.T) {
	old := idleTimeout
	idleTimeout = time.Second
	defer func() { idleTimeout = old }()

	var out, errOut output
	done := make(chan int, 1)
	start := time.Now()
	go func() { done <- run([]string{"demo", "--no-open"}, map[string]string{}, &out, &errOut) }()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("exit %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still serving after 20 seconds")
	}
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Errorf("stopped after %s", took)
	}
	for _, want := range []string{"It stops by itself after 1 second without use.\n", "Stopped: nobody asked for the picture for a while.\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
	// The address no longer answers.
	if _, err := (&http.Client{Timeout: 2 * time.Second}).Get(addressForm.FindString(out.String())); err == nil {
		t.Error("the address still answers after the stop")
	}
}

// Flags that belong to another command are wrong usage, and nothing is
// served.
func TestMapAndDemoUsage(t *testing.T) {
	h := testhome.New(t)
	for _, args := range [][]string{
		{"map", "--no-open", "--home", h.Dir, "--json"},
		{"map", "--no-open", "--home", h.Dir, "--verbose"},
		{"map", "--no-open", "--home", h.Dir, "stray"},
		{"map", "--no-open", "--home", ""},
		{"demo", "--no-open", "--home", h.Dir},
		{"demo", "--no-open", "--share"},
		{"demo", "--no-open", "--json"},
		{"demo", "--no-open", "stray"},
		{"scan", "--home", h.Dir, "--no-open"},
	} {
		p := browse(t, map[string]string{}, false, args...)
		if p.code != exitUsage || len(p.files) != 0 || addressForm.MatchString(p.stdout) {
			t.Errorf("credfall %q exited with %d", args, p.code)
		}
	}
	// A home directory that isn't there is a failure, as for scan.
	if p := browse(t, map[string]string{}, false, "map", "--no-open", "--home", h.Path("missing")); p.code != exitFailed || len(p.files) != 0 {
		t.Errorf("a missing home directory: exit %d", p.code)
	}
	// Nothing found is still a picture, and says what the text says.
	p := browse(t, map[string]string{}, false, "map", "--no-open", "--home", h.Dir)
	if doc := pageOf(t, p); p.code != exitOK || doc.Headline != "No usable AWS, GitHub or SSH keys found in the standard places." || doc.Best != "" {
		t.Errorf("an empty home directory: exit %d, %q", p.code, doc.Headline)
	}
}

// Hostile names reach the page's data escaped, as they reach the text.
func TestHostileNamesInThePicture(t *testing.T) {
	k := testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/evil\x1b[31mred\x07<script>alert(1)<script>\nnew-line.pem", k.OpenSSH(t))
	h.Write(".ssh/plain", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/config", []byte("Host <img-src=x-onerror=alert(1)>\n  User <b>root\n  IdentityFile ~/.ssh/plain\n"))

	p := browse(t, map[string]string{}, false, "map", "--no-open", "--home", h.Dir)
	data := p.files["/data.json"]
	for _, bad := range []string{"\x1b", "\x07", "<", ">", `\u001b`, `\u0007`} {
		if strings.Contains(data, bad) {
			t.Errorf("the page's data holds %q", bad)
		}
	}
	doc := pageOf(t, p)
	var labels []string
	for _, n := range doc.Nodes {
		labels = append(labels, n.Label)
	}
	all := strings.Join(labels, "\n")
	for _, want := range []string{`SSH key ~/.ssh/evil\x1b[31mred\x07<script>alert(1)<script>\x0anew-line.pem`, "<img-src=x-onerror=alert(1)> as <b>root"} {
		if !strings.Contains(all, want) {
			t.Errorf("the page's data lacks the name %q, as text:\n%s", want, all)
		}
	}
	// The page itself is the same for every result: no name is in it.
	for _, path := range []string{"/", "/page.js", "/page.css"} {
		if strings.Contains(p.files[path], "alert(") || strings.Contains(p.files[path], "evil") {
			t.Errorf("%s holds a name from the scan", path)
		}
	}
}
