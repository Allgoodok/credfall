//go:build linux

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// Blocker 4, the no connections test, for scan.
//
// The real program is built and run under strace, which lists every network
// call it makes. A scan may not create an internet socket of either kind, in
// any form of its output.
//
// It runs on Linux only, where strace exists. Elsewhere, and where strace is
// missing, it is skipped, unless needStrace is set: CI sets it, so that a
// missing tool can't pass for a clean result.
const needStrace = "CREDFALL_NEED_STRACE"

// openSocket makes the test binary open a socket and stop. It is the check
// on the check: if strace doesn't show that socket, a clean trace of the
// scan would mean nothing.
const openSocket = "CREDFALL_OPEN_SOCKET"

func TestMain(m *testing.M) {
	if os.Getenv(openSocket) != "" {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			os.Exit(3)
		}
		l.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// internetCalls returns the lines of a trace that create or use an internet
// socket.
func internetCalls(trace string) []string {
	var out []string
	for _, line := range strings.Split(trace, "\n") {
		if strings.Contains(line, "AF_INET") || strings.Contains(line, "PF_INET") {
			out = append(out, line)
		}
	}
	return out
}

// traced runs a program under strace and returns what it printed and the
// trace of its network calls.
func traced(t *testing.T, strace string, env []string, program string, args ...string) (output, trace string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "trace")
	cmd := exec.Command(strace, append([]string{"-f", "-e", "trace=network", "-o", file, program}, args...)...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v under strace: %v\n%s", filepath.Base(program), args, err, out)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "+++ exited with 0 +++") {
		t.Fatalf("the trace doesn't show the program finishing:\n%s", data)
	}
	return string(out), string(data)
}

func TestBlocker4ScanMakesNoConnections(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		if os.Getenv(needStrace) != "" {
			t.Fatal("strace is needed for this test and isn't installed")
		}
		t.Skip("strace isn't installed")
	}

	// The check on the check: a program that opens a socket is caught.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, trace := traced(t, strace, []string{openSocket + "=1"}, self); len(internetCalls(trace)) == 0 {
		t.Fatalf("strace didn't show a socket that was opened on purpose:\n%s", trace)
	}

	// The program as users get it, not the test binary.
	bin := filepath.Join(t.TempDir(), "credfall")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the program couldn't be built: %v\n%s", err, out)
	}

	// Every scan here passes --home with an invented home directory.
	a := testhome.NewAcme(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"scan", "--home", a.Dir}, "4 credentials  →  at least 12 things they open"},
		{[]string{"--home", a.Dir, "--verbose"}, "Ignored 6 public keys"},
		{[]string{"scan", "--home", a.Dir, "--json"}, `"credentials": 4`},
		{[]string{"scan", "--home", a.Dir, "--share"}, "replaced by placeholders"},
		{[]string{"scan", "--home", a.Dir, "--share", "--json"}, `"names_replaced": true`},
	} {
		out, trace := traced(t, strace, []string{"HOME=" + a.Dir, "TERM=xterm"}, bin, c.args...)
		if !strings.Contains(out, c.want) {
			t.Errorf("credfall %v didn't scan: the output lacks %q\n%s", c.args[1:], c.want, out)
		}
		for _, line := range internetCalls(trace) {
			t.Errorf("credfall %v made a network call: %s", c.args[1:], line)
		}
	}
}

// The reading of a trace is tested by itself, so that it is checked even
// where strace is missing.
func TestInternetCallsAreSpotted(t *testing.T) {
	trace := `1234  socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 3
1234  socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3
1234  socket(AF_INET6, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 4
1234  connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = 0
1234  +++ exited with 0 +++
`
	if got := internetCalls(trace); len(got) != 3 {
		t.Errorf("found %d internet calls, want 3: %q", len(got), got)
	}
	if got := internetCalls("1234  socket(AF_UNIX, SOCK_STREAM, 0) = 3\n1234  +++ exited with 0 +++\n"); len(got) != 0 {
		t.Errorf("a local socket was counted: %q", got)
	}
}
