//go:build linux

package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// Blocker 4, the no connections test.
//
// The real program is built and run under strace, which lists every network
// call it makes. A scan may not create an internet socket of either kind, in
// any form of its output. "map" and "demo" serve the picture, so they do
// open a socket: it may be bound to 127.0.0.1 only, nothing may connect out,
// and no socket may be IPv6.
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

// findStrace returns the path of strace, or skips the test.
func findStrace(t *testing.T) string {
	t.Helper()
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
	return strace
}

// buildProgram builds the program as users get it, not the test binary.
func buildProgram(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "credfall")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the program couldn't be built: %v\n%s", err, out)
	}
	return bin
}

func TestBlocker4ScanMakesNoConnections(t *testing.T) {
	strace := findStrace(t)
	bin := buildProgram(t)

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

// childOf returns the process that strace started: the program itself.
func childOf(parent int) int {
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// "pid (name) state ppid ...": the name may hold spaces, so read
		// on from the last bracket.
		if i := bytes.LastIndexByte(stat, ')'); i >= 0 {
			if f := strings.Fields(string(stat[i+1:])); len(f) > 1 && f[1] == strconv.Itoa(parent) {
				return pid
			}
		}
	}
	return 0
}

func TestBlocker4ThePictureStaysOnThisLaptop(t *testing.T) {
	strace := findStrace(t)
	bin := buildProgram(t)
	a := testhome.NewAcme(t)

	for _, args := range [][]string{
		{"map", "--no-open", "--home", a.Dir},
		{"map", "--no-open", "--share", "--home", a.Dir},
		{"demo", "--no-open"},
	} {
		file := filepath.Join(t.TempDir(), "trace")
		cmd := exec.Command(strace, append([]string{"-f", "-e", "trace=network", "-o", file, bin}, args...)...)
		cmd.Env = []string{"HOME=" + a.Dir, "TERM=xterm"}
		// A group of its own, so that a stuck run can be ended whole.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var errOut bytes.Buffer
		cmd.Stderr = &errOut
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		kill := func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

		// Read what it prints, and pick out the address.
		lines := make(chan string, 256)
		var printed bytes.Buffer
		go func() {
			sc := bufio.NewScanner(io.TeeReader(stdout, &printed))
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			for sc.Scan() {
				select {
				case lines <- sc.Text():
				default:
				}
			}
			close(lines)
			exited <- cmd.Wait()
		}()
		address := ""
		timeout := time.After(60 * time.Second)
	wait:
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("credfall %v ended before it printed an address:\n%s", args[:1], errOut.String())
				}
				if address = addressForm.FindString(line); address != "" {
					break wait
				}
			case <-timeout:
				kill()
				t.Fatalf("credfall %v printed no address", args[:1])
			}
		}

		// Fetch the page once, as a browser does.
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Timeout: 20 * time.Second}
		// The address with the token leads on to the page. Its data is
		// in the same folder.
		from := address
		for _, want := range []string{"<title>credfall</title>", `"headline":"4 keys. At least 12 things fall."`} {
			resp, err := client.Get(from)
			if err != nil {
				kill()
				t.Fatalf("credfall %v: the page couldn't be fetched: %v", args[:1], err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(want)) {
				kill()
				t.Fatalf("credfall %v: the page wasn't served: status %d", args[:1], resp.StatusCode)
			}
			from = resp.Request.URL.ResolveReference(&url.URL{Path: "data.json"}).String()
		}
		client.CloseIdleConnections()

		// Ctrl-C, sent to the program itself.
		pid := childOf(cmd.Process.Pid)
		if pid == 0 {
			kill()
			t.Fatalf("credfall %v: the program strace started wasn't found", args[:1])
		}
		if err := syscall.Kill(pid, syscall.SIGINT); err != nil {
			kill()
			t.Fatal(err)
		}
		// Go on reading until it ends.
		go func() {
			for range lines {
			}
		}()
		select {
		case err := <-exited:
			if err != nil {
				t.Fatalf("credfall %v under strace: %v\n%s", args[:1], err, errOut.String())
			}
		case <-time.After(30 * time.Second):
			kill()
			t.Fatalf("credfall %v didn't stop on Ctrl-C", args[:1])
		}
		if !strings.Contains(printed.String(), "Stopped.") {
			t.Errorf("credfall %v didn't say that it stopped:\n%s", args[:1], printed.String())
		}

		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		trace := string(data)
		if !strings.Contains(trace, "+++ exited with 0 +++") {
			t.Errorf("credfall %v: the trace doesn't show the program finishing", args[:1])
		}
		faults := pictureFaults(trace)
		for _, f := range faults {
			t.Errorf("credfall %v: %s", args[:1], f)
		}
		if len(faults) > 0 {
			t.Logf("the trace:\n%s", trace)
		}
	}
}
