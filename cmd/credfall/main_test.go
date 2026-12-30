package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// credfall runs a command the way main does, with an empty environment.
//
// Every test that scans must pass --home with an invented home directory.
// No test may scan a real one.
func credfall(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, map[string]string{}, &out, &errOut)
	return code, out.String(), errOut.String()
}

func mustScan(t *testing.T, h *testhome.Home, extra ...string) string {
	t.Helper()
	code, out, errOut := credfall(t, append([]string{"scan", "--home", h.Dir}, extra...)...)
	if code != exitOK {
		t.Fatalf("scan exited with %d: %s", code, errOut)
	}
	// --json warns that what it prints is sensitive, and says so on stderr,
	// so that the JSON on stdout stays clean.
	warned := strings.Contains(errOut, "Treat it as sensitive.\n")
	asJSON := false
	for _, arg := range extra {
		asJSON = asJSON || arg == "--json"
	}
	if warned != asJSON {
		t.Errorf("--json %v, warning %v", asJSON, warned)
	}
	errOut = strings.Replace(errOut, jsonWarning, "", 1)
	if errOut != "" && !strings.Contains(errOut, "administrator") {
		t.Errorf("scan wrote to stderr: %s", errOut)
	}
	return out
}

// Blocker 2: a home directory with public keys, certificates, known_hosts and
// authorized_keys, and no private keys, reports zero credentials.
func TestBlocker2PublicKeysAreNotCredentials(t *testing.T) {
	ed, rsaKey, ec, ca := testhome.Ed25519(t), testhome.RSA(t), testhome.ECDSA(t), testhome.Ed25519(t)
	hw := testhome.Hardware(t)
	h := testhome.New(t)
	h.Write(".ssh/id_rsa", rsaKey.PublicLine("a public key named like a private one"))
	h.Write(".ssh/secret.pem", ed.PKIXPublic(t))
	h.Write(".ssh/key.pem", rsaKey.RSAPublic(t))
	h.WriteMode(".ssh/id_ed25519.pub", ed.PublicLine("me@laptop"), 0o644)
	h.WriteMode(".ssh/id_ecdsa.pub", ec.SSH2Public(), 0o644)
	h.WriteMode(".ssh/id_ed25519-cert.pub", ed.Cert(t, ca, []string{"deploy"}, time.Now().Add(time.Hour)), 0o644)
	h.WriteMode(".ssh/server.crt", testhome.X509Cert(t), 0o644)
	h.WriteMode(".ssh/id_ed25519_sk.pub", hw.PublicLine, 0o644)
	h.Write(".ssh/authorized_keys", append(testhome.AuthorizedKeysLine(`command="/bin/true"`, ed), testhome.AuthorizedKeysLine("", ec)...))
	h.WriteMode(".ssh/known_hosts", append(testhome.KnownHostsLine("bastion.example.com", ed), testhome.HashedKnownHostsLine(t, rsaKey)...), 0o644)

	out := mustScan(t, h)
	if !strings.Contains(out, "No usable AWS, GitHub or SSH keys found in the standard places.") {
		t.Errorf("public material was reported as a credential:\n%s", out)
	}
	if strings.Contains(out, "If someone got into this laptop") || strings.Contains(out, " credential") || strings.Contains(out, "SSH key ") {
		t.Errorf("a count of private keys was printed:\n%s", out)
	}
	if strings.Contains(out, "COULDN'T CHECK") {
		t.Errorf("valid public material was listed as a problem:\n%s", out)
	}
	// Without the fingerprints: they are random letters, which now and
	// then spell a word.
	if strings.Contains(strings.ToLower(regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`).ReplaceAllString(out, "")), "safe") {
		t.Errorf("the output must never say the user is safe:\n%s", out)
	}

	verbose := mustScan(t, h, "--verbose")
	if !strings.Contains(verbose, "Ignored 10 public keys (harmless on their own).") {
		t.Errorf("--verbose doesn't count the ignored public keys:\n%s", verbose)
	}
	if !strings.Contains(verbose, "known_hosts lists 2 server keys") {
		t.Errorf("--verbose doesn't count known_hosts entries:\n%s", verbose)
	}
}

// Blocker 3: a private key named id_rsa.pub is found.
func TestBlocker3MisnamedPrivateKeyIsFound(t *testing.T) {
	k := testhome.RSA(t)
	h := testhome.New(t)
	h.WriteMode(".ssh/id_rsa.pub", k.OpenSSH(t), 0o644)

	out := mustScan(t, h)
	if !strings.Contains(out, "  1 credential  →  at least 1 thing it opens\n") || !strings.Contains(out, "~/.ssh/id_rsa.pub") {
		t.Errorf("the private key named id_rsa.pub was not found:\n%s", out)
	}
	if !strings.Contains(out, k.Fingerprint) || !strings.Contains(out, "no passphrase") {
		t.Errorf("the key's details are missing:\n%s", out)
	}
	if !strings.Contains(out, "can be read by other users") {
		t.Errorf("no note about its permissions:\n%s", out)
	}
}

// richHome holds every kind of file the scan has to cope with.
func richHome(t *testing.T) (*testhome.Home, [][]byte) {
	t.Helper()
	ed, rsaKey, ec, dsaKey, ca := testhome.Ed25519(t), testhome.RSA(t), testhome.ECDSA(t), testhome.DSA(t), testhome.Ed25519(t)
	hw := testhome.Hardware(t)
	h := testhome.New(t)

	private := map[string][]byte{
		".ssh/id_ed25519":       ed.OpenSSH(t),
		".ssh/id_ed25519.copy":  ed.PKCS8(t),
		".ssh/id_rsa":           rsaKey.OpenSSHLocked(t),
		".ssh/old_rsa.pem":      rsaKey.LegacyPEM(t),
		".ssh/work":             ec.LegacyPEMLocked(t),
		".ssh/legacy_dsa":       dsaKey.LegacyPEM(t),
		".ssh/putty.ppk":        ec.PuTTY(t, 3, false),
		".ssh/putty-locked.ppk": ed.PuTTY(t, 2, true),
		".ssh/encrypted.p8":     testhome.EncryptedPKCS8(t),
		".ssh/id_ed25519_sk":    hw.Private,
	}
	var bodies [][]byte
	for rel, data := range private {
		h.Write(rel, data)
		bodies = append(bodies, data)
	}
	h.WriteMode(".ssh/id_ed25519.pub", ed.PublicLine("me@laptop"), 0o644)
	h.WriteMode(".ssh/work.pub", ec.PublicLine("work"), 0o644)
	h.WriteMode(".ssh/id_rsa.pub", ed.PublicLine("the wrong key"), 0o644)
	h.WriteMode(".ssh/id_ed25519-cert.pub", ed.Cert(t, ca, []string{"deploy"}, time.Now().Add(time.Hour)), 0o644)
	h.Write(".ssh/authorized_keys", testhome.AuthorizedKeysLine("", ed))
	h.WriteMode(".ssh/known_hosts", testhome.KnownHostsLine("bastion.example.com", ca), 0o644)
	h.Write(".ssh/config", []byte("Host bastion\n  HostName bastion.example.com\n  IdentityFile ~/.ssh/id_ed25519\n"))
	h.Write(".ssh/broken", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n"))
	h.Write(".ssh/empty", nil)
	h.Symlink("id_ed25519", ".ssh/link-to-key")
	h.Symlink(h.Path(".ssh/nothing"), ".ssh/dangling")
	h.Fifo(".ssh/agent.pipe")
	h.Mkdir(".ssh/sockets")
	h.Write(".aws/credentials", []byte("[default]\n"))
	return h, bodies
}

// Blocker 6: nothing on the machine is changed. Hash the invented home
// directory before and after every command.
func TestBlocker6NothingIsChanged(t *testing.T) {
	h, _ := richHome(t)
	commands := [][]string{
		{"scan", "--home", h.Dir},
		{"scan", "--home", h.Dir, "--verbose"},
		{"--home", h.Dir},
		{"--home=" + h.Dir, "--verbose"},
		{"scan", "--home", h.Dir, "--json"},
		{"scan", "--home", h.Dir, "--share"},
		{"--home", h.Dir, "--share", "--json", "--verbose"},
		{"version"},
		{"help"},
		{"scan", "--home", h.Dir, "--no-such-flag"},
		{"scan", "--home", h.Dir, "extra"},
		{"no-such-command", "--home", h.Dir},
	}
	for _, args := range commands {
		before := h.Hash()
		credfall(t, args...)
		if after := h.Hash(); after != before {
			t.Errorf("credfall %s changed the home directory", strings.Join(args[:1], " "))
		}
	}
	// The commands that serve the picture, fetched as a browser does.
	for _, args := range [][]string{
		{"map", "--no-open", "--home", h.Dir},
		{"map", "--no-open", "--share", "--home", h.Dir},
		{"demo", "--no-open"},
	} {
		before := h.Hash()
		if p := browse(t, map[string]string{"HOME": h.Dir}, false, args...); p.code != exitOK || p.files["/data.json"] == "" {
			t.Errorf("credfall %s served no picture: exit %d", args[0], p.code)
		}
		if after := h.Hash(); after != before {
			t.Errorf("credfall %s changed the home directory", args[0])
		}
	}
}

// The rich home gives the result worked out by hand.
func TestScanOfRichHome(t *testing.T) {
	h, _ := richHome(t)
	out := mustScan(t, h, "--verbose")

	for _, want := range []string{
		// Ten files hold private material. One is a hardware handle, and
		// the Ed25519 and RSA keys each sit in several files, so six
		// credentials remain: Ed25519, RSA, DSA, the ECDSA key in PuTTY
		// form, the same ECDSA key paired only by guess, and the encrypted
		// file nothing identifies.
		// Only the Ed25519 key is named by the config. Each of the other five
		// opens something that can't be seen, which counts as one thing.
		"  6 credentials  →  at least 6 things they open\n",
		"CUT THIS FIRST\n  SSH key ~/.ssh/id_ed25519. Best cut from what we can see: without it, 1 of the 6 things above can't be reached.\n  5 other keys protect as many.",
		"UNKNOWN REACH\n  5 keys have unknown reach and may matter more than this shows: SSH key ~/.ssh/encrypted.p8; SSH key ~/.ssh/id_rsa; SSH key ~/.ssh/legacy_dsa; SSH key ~/.ssh/putty.ppk; SSH key ~/.ssh/work.\n",
		// Ed25519 in three formats and through a link is one credential.
		"SSH key ~/.ssh/id_ed25519\n",
		"same key also at ~/.ssh/id_ed25519.copy",
		"same key also at ~/.ssh/link-to-key",
		"same key also at ~/.ssh/putty-locked.ppk",
		"the copy at ~/.ssh/id_ed25519 has no passphrase",
		"has a certificate for users deploy, valid until",
		"this key also opens this machine",
		// RSA: a locked copy and an unlocked one.
		"the copy at ~/.ssh/old_rsa.pem has no passphrase",
		"~/.ssh/id_rsa.pub sits next to this key but belongs to a different one",
		// A locked legacy key is paired with its .pub by guess.
		"(guessed)",
		"fingerprint taken from ~/.ssh/work.pub",
		// A locked key with no public half anywhere.
		"key of unknown type, locked with a passphrase, fingerprint unknown",
		"HARDWARE KEYS\n  ~/.ssh/id_ed25519_sk: useless without the physical key",
		"COULDN'T CHECK",
		"~/.ssh/broken line 1: private key header with no valid key body",
		"~/.ssh/dangling: is a link that leads nowhere",
		"~/.ssh/agent.pipe: not a regular file; not opened",
		"Ignored 5 public keys (harmless on their own).",
		"known_hosts lists 1 server key.",
		"Checked: ~/.aws/credentials, ~/.ssh\n",
		// The config names the Ed25519 key for the bastion.
		"     └─ opens bastion.example.com (alias bastion) (configured: ~/.ssh/config line 3)\n",
		"No connections were made. No key values are shown or saved.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// One bad file still leaves results for the others.
func TestBrokenInputDoesNotStopTheScan(t *testing.T) {
	k := testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/a-broken", []byte("-----BEGIN RSA PRIVATE KEY-----\n\x00\x01\x02\n"))
	h.Write(".ssh/b-binary", bytes.Repeat([]byte{0xff, 0x00, '\n'}, 500))
	h.Write(".ssh/c-huge", bytes.Repeat([]byte("x"), 1<<20+1))
	h.Write(".ssh/z-good", k.OpenSSH(t))

	out := mustScan(t, h)
	if !strings.Contains(out, "  1 credential  →  at least 1 thing it opens\n") || !strings.Contains(out, "~/.ssh/z-good") {
		t.Errorf("the good key was lost:\n%s", out)
	}
	if !strings.Contains(out, "~/.ssh/a-broken line 1") || !strings.Contains(out, "~/.ssh/c-huge: larger than 1 MB") {
		t.Errorf("the bad files are not listed:\n%s", out)
	}
}

// Hostile names: terminal codes and markup in a file name and in a
// certificate's user names.
func TestHostileNamesAreEscaped(t *testing.T) {
	k, ca := testhome.Ed25519(t), testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/evil\x1b[31mred\x07<script>alert(1)<script>\nnew-line.pem", k.OpenSSH(t))
	h.Write(".ssh/evil-cert.pub", k.Cert(t, ca, []string{"root\x1b[2J", "ok"}, time.Now().Add(time.Hour)))
	h.Write(".ssh/broken\x1b]0;title\x07", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"))

	out := mustScan(t, h, "--verbose")
	for _, bad := range []string{"\x1b", "\x07", "\nnew-line.pem"} {
		if strings.Contains(out, bad) {
			t.Errorf("a raw control character reached the output: %q", bad)
		}
	}
	for _, want := range []string{`evil\x1b[31mred\x07<script>alert(1)<script>\x0anew-line.pem`, `users root\x1b[2J, ok`, `broken\x1b]0;title\x07`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks the escaped name %q:\n%s", want, out)
		}
	}

	// The same holds for --json. The names are cleaned before they go in,
	// so they come out escaped the same way, and markup is escaped again.
	js := mustScan(t, h, "--json")
	for _, bad := range []string{"\x1b", "\x07", "<script>", `\u001b`, `\u0007`} {
		if strings.Contains(js, bad) {
			t.Errorf("a control character or markup reached the JSON: %q", bad)
		}
	}
	var doc struct {
		Nodes []struct{ Label string }
	}
	if err := json.Unmarshal([]byte(js), &doc); err != nil {
		t.Fatalf("the JSON can't be read: %v", err)
	}
	found := false
	for _, n := range doc.Nodes {
		found = found || n.Label == `SSH key ~/.ssh/evil\x1b[31mred\x07<script>alert(1)<script>\x0anew-line.pem`
	}
	if !found {
		t.Errorf("the JSON lacks the escaped name:\n%s", js)
	}
}

// No piece of any private key file may appear in what is printed. The full
// leak test, blocker 1, arrives with the other finders in M2.
func TestNoKeyBytesInOutput(t *testing.T) {
	h, files := richHome(t)
	var printed string
	for _, args := range [][]string{{"scan", "--home", h.Dir}, {"scan", "--home", h.Dir, "--verbose"}, {"scan", "--home", h.Dir, "--json"}, {"scan", "--home", h.Dir, "--share", "--verbose"}} {
		_, out, errOut := credfall(t, args...)
		printed += out + errOut
	}
	const window = 12
	for _, file := range files {
		body := testhome.Body(file)
		if len(body) < window {
			t.Fatalf("test file has no body to search for")
		}
		for i := 0; i+window <= len(body); i++ {
			if strings.Contains(printed, body[i:i+window]) {
				t.Fatalf("a piece of a private key file was printed: %q", body[i:i+window])
			}
		}
	}
}

// With --home, a link out of the invented home is not followed. This is what
// keeps a scan in a test from reading the real machine.
func TestHomeIsNotEscaped(t *testing.T) {
	k := testhome.Ed25519(t)
	outside := testhome.New(t)
	target := outside.Write(".ssh/id_ed25519", k.OpenSSH(t))

	h := testhome.New(t)
	h.Symlink(target, ".ssh/id_ed25519")

	out := mustScan(t, h)
	if !strings.Contains(out, "No usable AWS, GitHub or SSH keys found in the standard places.") {
		t.Errorf("a key outside the home directory was read:\n%s", out)
	}
	if !strings.Contains(out, "~/.ssh/id_ed25519: points outside the directory given with --home; not read") {
		t.Errorf("the link is not listed under COULDN'T CHECK:\n%s", out)
	}
	if strings.Contains(out, k.Fingerprint) {
		t.Errorf("the fingerprint of an outside key was printed")
	}
}

func TestNothingFound(t *testing.T) {
	h := testhome.New(t)
	out := mustScan(t, h)
	if !strings.Contains(out, "No usable AWS, GitHub or SSH keys found in the standard places.") || !strings.Contains(out, "Checked: ~/.ssh\n") {
		t.Errorf("unexpected output:\n%s", out)
	}

	empty := &testhome.Home{Dir: t.TempDir()}
	code, out, _ := credfall(t, "scan", "--home", empty.Dir)
	if code != exitOK || !strings.Contains(out, "Not on this machine: ") || !strings.Contains(out, ", ~/.ssh\n") {
		t.Errorf("a home with no .ssh folder: code=%d\n%s", code, out)
	}
}

// Exit codes: 0 finished, whatever was found; 1 failed; 2 wrong usage.
func TestExitCodes(t *testing.T) {
	k := testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/id_ed25519", k.OpenSSH(t))
	file := h.Write("a-file", nil)

	cases := []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--home", h.Dir}, exitOK}, // finding keys is not an error
		{[]string{"--home", h.Dir}, exitOK},
		{[]string{"version"}, exitOK},
		{[]string{"help"}, exitOK},
		{[]string{"scan", "--home", h.Path("missing")}, exitFailed},
		{[]string{"scan", "--home", file}, exitFailed},
		{[]string{"scan", "--home", h.Dir, "--no-such-flag"}, exitUsage},
		{[]string{"scan", "--home", h.Dir, "stray"}, exitUsage},
		{[]string{"scan", "--home"}, exitUsage},
		// An empty value, as from an unset shell variable, must never fall
		// through to the real home directory.
		{[]string{"scan", "--home", ""}, exitUsage},
		{[]string{"--home="}, exitUsage},
		{[]string{"scan", "--home", "", "--verbose"}, exitUsage},
		{[]string{"frobnicate"}, exitUsage},
		{[]string{"evil\x1b[31m"}, exitUsage},
	}
	for _, c := range cases {
		code, _, errOut := credfall(t, c.args...)
		if code != c.want {
			t.Errorf("credfall %q exited with %d, want %d", c.args, code, c.want)
		}
		if strings.Contains(errOut, "\x1b") {
			t.Errorf("credfall %q printed a raw control character", c.args)
		}
	}

	if _, out, _ := credfall(t, "version"); !strings.HasPrefix(out, "credfall ") {
		t.Errorf("version printed %q", out)
	}
}

// Colour is used only when the result goes to a terminal, and never when
// NO_COLOR is set.
func TestColourOnlyOnATerminal(t *testing.T) {
	// A character device stands in for a terminal.
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	file, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	pipeRead, pipeWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeRead.Close()
	defer pipeWrite.Close()

	for _, c := range []struct {
		name string
		env  map[string]string
		out  io.Writer
		want bool
	}{
		{"a terminal", map[string]string{"TERM": "xterm-256color"}, device, true},
		{"a terminal, with nothing in the environment", nil, device, true},
		{"NO_COLOR set", map[string]string{"NO_COLOR": "1"}, device, false},
		{"NO_COLOR set to anything", map[string]string{"NO_COLOR": "false"}, device, false},
		{"NO_COLOR empty, which means not set", map[string]string{"NO_COLOR": ""}, device, true},
		{"a terminal with no colour", map[string]string{"TERM": "dumb"}, device, false},
		{"a file", nil, file, false},
		{"a pipe", nil, pipeWrite, false},
		{"not a file at all", nil, &bytes.Buffer{}, false},
	} {
		if got := wantColor(c.env, c.out); got != c.want {
			t.Errorf("%s: colour is %v, want %v", c.name, got, c.want)
		}
	}

	// A whole run into a file or a pipe writes no terminal code.
	h := testhome.New(t)
	h.Write(".ssh/id_ed25519", testhome.Ed25519(t).OpenSSH(t))
	if code := run([]string{"scan", "--home", h.Dir, "--verbose"}, map[string]string{"TERM": "xterm-256color"}, file, io.Discard); code != exitOK {
		t.Fatalf("exit code %d", code)
	}
	written, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(written, []byte("  1 credential  →  at least 1 thing it opens\n")) || bytes.ContainsRune(written, '\x1b') {
		t.Errorf("output to a file:\n%q", written)
	}
}
