package main

import (
	"regexp"
	"strings"
	"testing"
)

// How a trace of "map" or "demo" is read, for blocker 4. The trace itself
// is made on Linux only. This part runs everywhere.

var (
	tracedAddress = regexp.MustCompile(`inet_addr\("([^"]*)"\)`)
	loopbackBind  = regexp.MustCompile(`bind\(\d+, \{sa_family=AF_INET, sin_port=htons\(\d+\), sin_addr=inet_addr\("127\.0\.0\.1"\)\}`)
)

// pictureFaults returns what a trace of "map" or "demo" shows that the
// promise forbids: an IPv6 socket, or any address but 127.0.0.1 in a bind,
// a connect or anything else. It also says when the trace shows no server
// at all, since then it proves nothing.
func pictureFaults(trace string) []string {
	var out []string
	for _, line := range strings.Split(trace, "\n") {
		switch {
		case strings.Contains(line, "AF_INET6") || strings.Contains(line, "PF_INET6"):
			out = append(out, "an IPv6 socket: "+line)
		case strings.Contains(line, "connect(") || strings.Contains(line, "connect resumed"):
			// To anything at all: another machine, this one, or a
			// socket file such as a local service's.
			out = append(out, "a connection made by the program: "+line)
		}
		for _, m := range tracedAddress.FindAllStringSubmatch(line, -1) {
			if m[1] != "127.0.0.1" {
				out = append(out, "an address other than 127.0.0.1: "+line)
			}
		}
	}
	if !loopbackBind.MatchString(trace) {
		out = append(out, "the trace shows no socket bound to 127.0.0.1, so it shows no server")
	}
	// An accept that brought a request in names where it came from.
	accepted := false
	for _, line := range strings.Split(trace, "\n") {
		accepted = accepted || (strings.Contains(line, "accept") && strings.Contains(line, `inet_addr("127.0.0.1")`))
	}
	if !accepted {
		out = append(out, "the trace shows no request being accepted")
	}
	return out
}

// The reading of such a trace is tested by itself, so that it is checked
// even where strace is missing.
func TestPictureFaultsAreSpotted(t *testing.T) {
	clean := `1234  socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_TCP) = 3
1234  setsockopt(3, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0
1234  bind(3, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
1234  listen(3, 4096)                   = 0
1234  getsockname(3, {sa_family=AF_INET, sin_port=htons(40123), sin_addr=inet_addr("127.0.0.1")}, [112 => 16]) = 0
1235  accept4(3, {sa_family=AF_INET, sin_port=htons(51000), sin_addr=inet_addr("127.0.0.1")}, [112 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 4
1234  --- SIGINT {si_signo=SIGINT, si_code=SI_USER, si_pid=1, si_uid=1000} ---
1234  +++ exited with 0 +++
`
	if got := pictureFaults(clean); len(got) != 0 {
		t.Errorf("a clean trace has faults: %q", got)
	}
	// strace splits a call in two when another thread gets in between.
	split := strings.Replace(clean, `1235  accept4(3, {sa_family=AF_INET, sin_port=htons(51000), sin_addr=inet_addr("127.0.0.1")}, [112 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 4`, "1235  accept4(3,  <unfinished ...>\n1236  epoll_pwait(4,  <unfinished ...>\n1235  <... accept4 resumed>{sa_family=AF_INET, sin_port=htons(51000), sin_addr=inet_addr(\"127.0.0.1\")}, [112 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 4", 1)
	if got := pictureFaults(split); len(got) != 0 || split == clean {
		t.Errorf("a clean trace with a split call has faults: %q", got)
	}
	for name, trace := range map[string]string{
		"a bind to every address":           strings.Replace(clean, `htons(0), sin_addr=inet_addr("127.0.0.1")`, `htons(0), sin_addr=inet_addr("0.0.0.0")`, 1),
		"an IPv6 socket":                    clean + "1234  socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 5\n",
		"a connection out":                  clean + `1234  connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = 0` + "\n",
		"a connection to itself":            clean + `1234  connect(5, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("127.0.0.1")}, 16) = 0` + "\n",
		"a connection to a socket file":     clean + `1234  connect(5, {sa_family=AF_UNIX, sun_path="/var/run/docker.sock"}, 23) = 0` + "\n",
		"a connection split in two":         clean + "1234  connect(5,  <unfinished ...>\n1236  <... connect resumed>{sa_family=AF_UNIX, sun_path=\"/run/x\"}, 9) = 0\n",
		"the probe Go makes for IPv6":       clean + "1234  socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_TCP) = 5\n1234  bind(5, {sa_family=AF_INET6, sin6_port=htons(0), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"::1\", &sin6_addr), sin6_scope_id=0}, 28) = 0\n",
		"a packet sent out":                 clean + `1234  sendto(5, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, 16) = 1` + "\n",
		"a request from elsewhere":          strings.Replace(clean, `htons(51000), sin_addr=inet_addr("127.0.0.1")`, `htons(51000), sin_addr=inet_addr("192.0.2.7")`, 1),
		"no server at all":                  "1234  +++ exited with 0 +++\n",
		"a server nobody asked, only tried": strings.Replace(clean, `accept4(3, {sa_family=AF_INET, sin_port=htons(51000), sin_addr=inet_addr("127.0.0.1")}, [112 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 4`, `accept4(3, 0xc00011fb18, [112], SOCK_CLOEXEC|SOCK_NONBLOCK) = -1 EAGAIN (Resource temporarily unavailable)`, 1),
		"a server nobody asked":             strings.Replace(clean, "1235  accept4(3, {sa_family=AF_INET, sin_port=htons(51000), sin_addr=inet_addr(\"127.0.0.1\")}, [112 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 4\n", "", 1),
	} {
		if got := pictureFaults(trace); len(got) == 0 {
			t.Errorf("%s: no fault was found", name)
		}
	}
}
