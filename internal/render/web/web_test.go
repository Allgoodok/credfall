package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/demo"
	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// serve starts a server for some data and stops it when the test ends.
func serve(t *testing.T, data string) *Server {
	t.Helper()
	s, err := Listen([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Serve(ctx, time.Minute)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s
}

// plain is a client that follows no redirect and keeps no cookie.
func plain() *http.Client {
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetch(t *testing.T, c *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func get(t *testing.T, address string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// signIn swaps the token for the cookie, as a browser's first request does.
func signIn(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	resp, _ := fetch(t, plain(), get(t, s.URL()))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the first request got %d, want a redirect", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatal("the first request set no cookie")
	return nil
}

// Blocker 4, on every platform: the server listens on this laptop only.
func TestListenerIsLoopback(t *testing.T) {
	s := serve(t, "{}")
	addr, ok := s.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener's address is a %T", s.Addr())
	}
	if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.IP.To4() == nil {
		t.Errorf("listening on %s, want 127.0.0.1", addr.IP)
	}
	if addr.Port == 0 {
		t.Error("no port")
	}
	if !strings.HasPrefix(s.URL(), fmt.Sprintf("http://127.0.0.1:%d/?t=", addr.Port)) {
		t.Errorf("the address is %s", regexp.MustCompile(`t=.*`).ReplaceAllString(s.URL(), "t=…"))
	}
	// The token is at least 128 bits. It is 256.
	if token := strings.SplitN(s.URL(), "?t=", 2)[1]; len(token) < 32 || len(token) != 64 {
		t.Errorf("the token has %d hexadecimal digits", len(token))
	}
}

// Two servers never share a token or a session.
func TestTokensDiffer(t *testing.T) {
	a, b := serve(t, "{}"), serve(t, "{}")
	if a.token == b.token || a.session == b.session || a.token == a.session || a.prefix == b.prefix {
		t.Error("a token, a session or a folder was used twice")
	}
	if !regexp.MustCompile(`^/[0-9a-f]{32}/$`).MatchString(a.prefix) || strings.Contains(a.token+a.session, strings.Trim(a.prefix, "/")) {
		t.Errorf("the folder is %d characters, or part of a secret", len(a.prefix))
	}
}

func TestTokenIsSwappedForACookieOnce(t *testing.T) {
	s := serve(t, `{"marker":"the-data"}`)
	base := "http://" + s.host
	folder := base + s.prefix

	// Before the token is used, nothing is served without it.
	for _, at := range []string{base + "/", folder} {
		if resp, body := fetch(t, plain(), get(t, at)); resp.StatusCode != http.StatusForbidden || strings.Contains(body, "<html") {
			t.Errorf("the page was served with no cookie: %d", resp.StatusCode)
		}
	}
	// A wrong token doesn't work, and doesn't use up the right one.
	if resp, _ := fetch(t, plain(), get(t, base+"/?t="+strings.Repeat("0", 64))); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a wrong token got %d", resp.StatusCode)
	}
	// Nor does the right token at another path.
	for _, at := range []string{folder + "data.json", folder, base + "/data.json"} {
		if resp, _ := fetch(t, plain(), get(t, at+"?t="+s.token)); resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 {
			t.Errorf("the token at another path got %d", resp.StatusCode)
		}
	}

	resp, _ := fetch(t, plain(), get(t, s.URL()))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != s.prefix {
		t.Fatalf("the first request got %d to %q, want a redirect to the address without the token", resp.StatusCode, resp.Header.Get("Location"))
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no cookie")
	}
	// The cookie is tied to the page's folder, so the browser sends it to
	// no other server on this laptop.
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != s.prefix || cookie.Path == "/" || cookie.Domain != "" {
		t.Errorf("the cookie is %+v, want HttpOnly, SameSite=Strict, the page's folder and no domain", cookie)
	}
	if cookie.Value == s.token || len(cookie.Value) < 32 {
		t.Error("the cookie is the token, or short")
	}

	// The token stops working.
	if resp, body := fetch(t, plain(), get(t, s.URL())); resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 || body != usedToken {
		t.Errorf("the token worked twice: %d %q", resp.StatusCode, body)
	}
	// So does a request that has the cookie and uses the token again.
	if resp, _ := fetch(t, plain(), get(t, s.URL(), cookie)); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the token worked twice with the cookie: %d", resp.StatusCode)
	}

	// With the cookie, the page and its three files are served.
	for name, want := range map[string][2]string{
		"":          {"text/html; charset=utf-8", "<title>credfall</title>"},
		"page.js":   {"text/javascript; charset=utf-8", "'use strict'"},
		"page.css":  {"text/css; charset=utf-8", "prefers-reduced-motion"},
		"data.json": {"application/json", "the-data"},
	} {
		resp, body := fetch(t, plain(), get(t, folder+name, cookie))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != want[0] || !strings.Contains(body, want[1]) {
			t.Errorf("%q: %d %q", name, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	// A wrong cookie gets nothing, and neither does a missing one.
	wrong := &http.Cookie{Name: cookieName, Value: strings.Repeat("0", 64)}
	for _, cookies := range [][]*http.Cookie{nil, {wrong}, {{Name: "other", Value: cookie.Value}}} {
		for _, name := range []string{"", "data.json", "page.js", "page.css"} {
			if resp, body := fetch(t, plain(), get(t, folder+name, cookies...)); resp.StatusCode != http.StatusForbidden || strings.Contains(body, "the-data") {
				t.Errorf("%q was served without the cookie: %d", name, resp.StatusCode)
			}
		}
	}
	// Nothing else exists, in the folder or outside it.
	for _, at := range []string{folder + "index.html", folder + "assets/page.js", folder + "data", folder + "favicon.ico", base + "/", base + "/data.json", base + "/page.js", base + "/favicon.ico", base + "//", base + "/../server.go", strings.TrimSuffix(folder, "/")} {
		if resp, body := fetch(t, plain(), get(t, at, cookie)); (resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMovedPermanently) || strings.Contains(body, "the-data") {
			t.Errorf("%s got %d", strings.TrimPrefix(at, base), resp.StatusCode)
		}
	}
}

// A browser follows the redirect and sends the cookie back, to this server
// and to no other.
func TestABrowserGetsThePage(t *testing.T) {
	s := serve(t, `{"marker":"first"}`)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, body := fetch(t, c, get(t, s.URL()))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<script src="page.js">`) || !strings.Contains(body, `href="page.css"`) {
		t.Fatalf("got %d", resp.StatusCode)
	}
	folder := resp.Request.URL
	if got := folder.String(); got != "http://"+s.host+s.prefix {
		t.Errorf("the page ends at %s, want the address without the token", regexp.MustCompile(`t=.*`).ReplaceAllString(got, "t=…"))
	}
	if resp, body := fetch(t, c, get(t, folder.String()+"data.json")); resp.StatusCode != http.StatusOK || !strings.Contains(body, "first") {
		t.Errorf("the data: %d", resp.StatusCode)
	}

	// Browsers keep cookies for 127.0.0.1 apart by path, not by port. So
	// another server on this laptop, on another port, is sent the cookie
	// only for the page's own folder, which nothing there asks for.
	for _, other := range []string{"http://127.0.0.1:1/", "http://127.0.0.1:1/data.json", "http://127.0.0.1:1/index.html", "http://" + s.host + "/"} {
		u, err := url.Parse(other)
		if err != nil {
			t.Fatal(err)
		}
		if got := jar.Cookies(u); len(got) != 0 {
			t.Errorf("the cookie would be sent to %s", other)
		}
	}

	// A second picture in the same browser doesn't take the first one's
	// cookie away.
	second := serve(t, `{"marker":"second"}`)
	resp2, _ := fetch(t, c, get(t, second.URL()))
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("the second picture got %d", resp2.StatusCode)
	}
	if resp, body := fetch(t, c, get(t, folder.String()+"data.json")); resp.StatusCode != http.StatusOK || !strings.Contains(body, "first") {
		t.Errorf("the first picture stopped working when a second was opened: %d", resp.StatusCode)
	}
	if resp, body := fetch(t, c, get(t, resp2.Request.URL.String()+"data.json")); resp.StatusCode != http.StatusOK || !strings.Contains(body, "second") {
		t.Errorf("the second picture's data: %d", resp.StatusCode)
	}
}

// Only the exact address and port is answered. This stops a web page that
// points a name of its own at this laptop.
func TestWrongHostIsRefused(t *testing.T) {
	s := serve(t, `{"marker":"the-data"}`)
	cookie := signIn(t, s)
	_, port, _ := net.SplitHostPort(s.host)
	for _, host := range []string{"localhost:" + port, "evil.example:" + port, "127.0.0.1", "127.0.0.1:1", "127.0.0.1." + ":" + port, "[::1]:" + port, "0.0.0.0:" + port, strings.ToUpper("LocalHost:" + port), ""} {
		for _, path := range []string{s.prefix, s.prefix + "data.json", "/?t=" + s.token} {
			req := get(t, "http://"+s.host+path, cookie)
			req.Host = host
			if host == "" {
				req.Host = "attacker.example"
			}
			resp, body := fetch(t, plain(), req)
			if resp.StatusCode != http.StatusForbidden || body != wrongHost || len(resp.Cookies()) != 0 {
				t.Errorf("Host %q, %s: %d %q", host, path, resp.StatusCode, body)
			}
		}
	}
	// The right one still works, so the refusals above were for the host.
	if resp, _ := fetch(t, plain(), get(t, "http://"+s.host+s.prefix+"data.json", cookie)); resp.StatusCode != http.StatusOK {
		t.Errorf("the right host got %d", resp.StatusCode)
	}
}

func TestOnlyGetIsAnswered(t *testing.T) {
	s := serve(t, `{"marker":"the-data"}`)
	cookie := signIn(t, s)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions, http.MethodPatch, "PROPFIND"} {
		for _, path := range []string{s.prefix, s.prefix + "data.json", "/"} {
			req, err := http.NewRequest(method, "http://"+s.host+path, strings.NewReader("x=1"))
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(cookie)
			// A request another site could make a browser send.
			req.Header.Set("Origin", "https://evil.example")
			resp, body := fetch(t, plain(), req)
			if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET" || strings.Contains(body, "the-data") {
				t.Errorf("%s %s: %d", method, path, resp.StatusCode)
			}
			for name := range resp.Header {
				if strings.HasPrefix(name, "Access-Control-") {
					t.Errorf("%s %s: a cross-origin header was sent: %s", method, path, name)
				}
			}
		}
	}
	// POST can't use the token either.
	fresh := serve(t, "{}")
	req, _ := http.NewRequest(http.MethodPost, fresh.URL(), nil)
	if resp, _ := fetch(t, plain(), req); resp.StatusCode != http.StatusMethodNotAllowed || len(resp.Cookies()) != 0 {
		t.Errorf("POST with the token: %d", resp.StatusCode)
	}
	if resp, _ := fetch(t, plain(), get(t, fresh.URL())); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the token was used up by a POST: %d", resp.StatusCode)
	}

	// "OPTIONS *" asks about the server and not about a page. Go would
	// answer it by itself, before any check. It is refused like the rest,
	// with the same headers.
	for _, host := range []string{s.host, "evil.example"} {
		answer := raw(t, s, "OPTIONS * HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		want := "HTTP/1.1 405 "
		if host != s.host {
			want = "HTTP/1.1 403 "
		}
		if !strings.HasPrefix(answer, want) || !strings.Contains(answer, "Content-Security-Policy: default-src 'none'") || !strings.Contains(answer, "Cache-Control: no-store") {
			t.Errorf("OPTIONS * for host %s got:\n%s", host, answer)
		}
	}
}

// raw sends bytes to the server as they are and returns the answer.
func raw(t *testing.T, s *Server, request string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", s.host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(conn)
	return string(answer)
}

// Every answer the server writes carries the headers, the refusals too.
func TestHeaders(t *testing.T) {
	s := serve(t, "{}")
	cookie := signIn(t, s)
	wrongHostReq := get(t, "http://"+s.host+"/")
	wrongHostReq.Host = "evil.example"
	post, _ := http.NewRequest(http.MethodPost, "http://"+s.host+"/", nil)
	fresh := serve(t, "{}")
	for name, req := range map[string]*http.Request{
		"the page":          get(t, "http://"+s.host+s.prefix, cookie),
		"the script":        get(t, "http://"+s.host+s.prefix+"page.js", cookie),
		"the style":         get(t, "http://"+s.host+s.prefix+"page.css", cookie),
		"the data":          get(t, "http://"+s.host+s.prefix+"data.json", cookie),
		"no cookie":         get(t, "http://"+s.host+s.prefix),
		"not found":         get(t, "http://"+s.host+s.prefix+"nothing", cookie),
		"outside the page":  get(t, "http://"+s.host+"/", cookie),
		"a used token":      get(t, s.URL()),
		"the wrong host":    wrongHostReq,
		"the wrong method":  post,
		"the first request": get(t, fresh.URL()),
	} {
		resp, _ := fetch(t, plain(), req)
		for header, want := range map[string]string{
			"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			"Cache-Control":           "no-store",
			"Referrer-Policy":         "no-referrer",
			"X-Content-Type-Options":  "nosniff",
		} {
			if got := resp.Header.Get(header); got != want {
				t.Errorf("%s: %s is %q", name, header, got)
			}
		}
		for header := range resp.Header {
			if strings.HasPrefix(header, "Access-Control-") || header == "Server" {
				t.Errorf("%s: header %s was sent", name, header)
			}
		}
	}
}

// No answer repeats what the request said.
func TestRefusalsEchoNothing(t *testing.T) {
	s := serve(t, "{}")
	const marker = "zzmarkerzz"
	req := get(t, "http://"+s.host+"/"+marker+"?t="+marker+"&"+marker+"=1")
	req.Header.Set("User-Agent", marker)
	req.Header.Set("Referer", "http://"+marker+".example/")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: marker})
	other := get(t, "http://"+s.host+"/"+marker)
	other.Host = marker + ".example"
	for _, r := range []*http.Request{req, other} {
		resp, body := fetch(t, plain(), r)
		dump := body
		for k, v := range resp.Header {
			dump += k + strings.Join(v, "")
		}
		if strings.Contains(dump, marker) {
			t.Errorf("the answer repeats the request: %q", dump)
		}
	}
}

func TestServeStops(t *testing.T) {
	// When nobody asks for a while.
	s, err := Listen([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	idled, err := s.Serve(context.Background(), 150*time.Millisecond)
	if err != nil || !idled {
		t.Fatalf("idled %v, error %v", idled, err)
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 20*time.Second {
		t.Errorf("stopped after %s", took)
	}
	if _, err := plain().Get("http://" + s.host + "/"); err == nil {
		t.Error("still answering after it stopped")
	}

	// A request that is let in puts the stop off.
	s, err = Listen([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan time.Duration, 1)
	start = time.Now()
	go func() {
		s.Serve(context.Background(), 2*time.Second)
		done <- time.Since(start)
	}()
	cookie := signIn(t, s)
	for i := 0; i < 10; i++ {
		time.Sleep(300 * time.Millisecond)
		resp, _ := fetch(t, plain(), get(t, "http://"+s.host+s.prefix+"data.json", cookie))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("got %d", resp.StatusCode)
		}
	}
	if took := <-done; took < 3*time.Second {
		t.Errorf("stopped after %s, though the picture was asked for during 3 seconds", took)
	}

	// A request that is refused does not: nobody was shown anything. With
	// refused requests coming all the time, it still stops.
	s, err = Listen([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	gave := make(chan bool, 1)
	go func() {
		idled, _ := s.Serve(context.Background(), 300*time.Millisecond)
		gave <- idled
	}()
	deadline := time.After(10 * time.Second)
	knocking := true
	for knocking {
		select {
		case idled := <-gave:
			if !idled {
				t.Error("it stopped, and not for being idle")
			}
			knocking = false
		case <-deadline:
			t.Fatal("refused requests kept the server alive")
		default:
			// No cookie, a wrong cookie, a wrong host, a wrong method.
			for _, req := range []*http.Request{
				get(t, "http://"+s.host+s.prefix),
				get(t, "http://"+s.host+s.prefix, &http.Cookie{Name: cookieName, Value: "x"}),
				get(t, "http://"+s.host+"/?t=wrong"),
			} {
				if resp, err := plain().Do(req); err == nil {
					resp.Body.Close()
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// When the context ends, as on Ctrl-C.
	s, err = Listen([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan bool, 1)
	go func() {
		idled, _ := s.Serve(ctx, time.Hour)
		stopped <- idled
	}()
	fetch(t, plain(), get(t, "http://"+s.host+"/"))
	cancel()
	select {
	case idled := <-stopped:
		if idled {
			t.Error("a stop on request was reported as idle")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still serving 5 seconds after the context ended")
	}
	if _, err := plain().Get("http://" + s.host + "/"); err == nil {
		t.Error("still answering after it stopped")
	}
}

// The page can run nothing but its own script, and the script never turns
// a string into markup or code. The policy the server sends would stop
// most of this too. This test stops it from being written.
func TestPageBuildsNoMarkupFromStrings(t *testing.T) {
	script, err := assets.ReadFile("assets/page.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout('", `setTimeout("`, "DOMParser", "createContextualFragment", "srcdoc", "javascript:", "http://", "https://", "//cdn", "import(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "sessionStorage", "indexedDB", "document.cookie"} {
		if bytes.Contains(script, []byte(bad)) && bad != "http://" {
			t.Errorf("page.js contains %q", bad)
		}
	}
	// The one address in the script is the SVG namespace, which is a name
	// and is never fetched.
	if n := bytes.Count(script, []byte("http://")); n != 1 || !bytes.Contains(script, []byte("'http://www.w3.org/2000/svg'")) {
		t.Errorf("page.js holds %d addresses, want only the SVG namespace", n)
	}
	// It asks for one thing, its own data.
	if n := bytes.Count(script, []byte("fetch(")); n != 1 || !bytes.Contains(script, []byte("fetch('data.json'")) {
		t.Errorf("page.js fetches %d things, want only data.json", n)
	}
	if !bytes.Contains(script, []byte("textContent")) {
		t.Error("page.js doesn't use textContent")
	}

	html, err := assets.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)<script(\s[^>]*)?>\s*[^<\s]`), // a script written into the page
		regexp.MustCompile(`(?i)<style`),
		regexp.MustCompile(`(?i)\sstyle\s*=`),
		regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		regexp.MustCompile(`(?i)(src|href)\s*=\s*"(https?:)?//`),
		regexp.MustCompile(`(?i)<(iframe|object|embed|form|base|img)\b`),
	} {
		if m := bad.Find(html); m != nil {
			t.Errorf("index.html contains %q", m)
		}
	}
	css, err := assets.ReadFile("assets/page.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"url(", "@import", "@font-face", "http"} {
		if bytes.Contains(css, []byte(bad)) {
			t.Errorf("page.css contains %q: it may load nothing", bad)
		}
	}
	// It follows the light or dark setting and the wish for less motion.
	for _, want := range []string{"prefers-color-scheme: dark", "prefers-reduced-motion: reduce", "line-through", ":focus-visible"} {
		if !bytes.Contains(css, []byte(want)) {
			t.Errorf("page.css lacks %q", want)
		}
	}
	// One legend, always there: solid, dashed, dotted.
	for _, want := range []string{"solid:", "dashed:", "dotted:"} {
		if !bytes.Contains(html, []byte(want)) {
			t.Errorf("the legend lacks %q", want)
		}
	}
}

// ---- what the page is given ----

func pageOf(t *testing.T, rep report.Report, opts Options) page {
	t.Helper()
	data, err := Data(rep, opts)
	if err != nil {
		t.Fatal(err)
	}
	var p page
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDemoPage(t *testing.T) {
	rep := demo.Report()
	p := pageOf(t, rep, Options{Demo: true})

	if p.Headline != "4 keys. At least 12 things fall." || p.Subline != "Cut one and at least 7 are protected." {
		t.Errorf("header: %q / %q", p.Headline, p.Subline)
	}
	if p.Best != "aws-key-1" || p.Banner != DemoBanner || p.Footer != FooterLocal || p.Team != "" {
		t.Errorf("best %q, banner %q, footer %q, team %q", p.Best, p.Banner, p.Footer, p.Team)
	}
	if strings.Contains(p.Footer, "No connections") {
		t.Error("the page is fetched over a connection, so it can't say none was made")
	}
	if len(p.Nodes) != 19 || len(p.Groups) != 0 {
		t.Errorf("%d nodes and %d groups, want 19 and none", len(p.Nodes), len(p.Groups))
	}

	// "Cut this": the best cut fades the seven things it protects, and the
	// identity between them. Every other key fades what the count says.
	types := map[string]string{}
	for _, n := range p.Nodes {
		types[n.ID] = n.Type
	}
	for _, c := range rep.Analysis.Cuts {
		cut, ok := p.Cuts[string(c.Credential)]
		if !ok {
			t.Fatalf("no cut for %s", c.Credential)
		}
		things := 0
		for _, id := range cut.Falls {
			if tp := types[id]; tp == "role" || tp == "host" || tp == "unknown" {
				things++
			}
			if id == string(c.Credential) {
				t.Errorf("%s is listed as falling with itself", id)
			}
		}
		if things != c.Protects {
			t.Errorf("cutting %s fades %d things, but the count says it protects %d", c.Credential, things, c.Protects)
		}
	}
	best := p.Cuts["aws-key-1"]
	if got := strings.Join(best.Falls, " "); got != "aws-identity-1 role-1 role-2 role-3 unknown-4 unknown-1 unknown-2 unknown-3" {
		t.Errorf("the best cut fades %s", got)
	}
	if best.Says != `AWS key AKIA…ACME, profile "ci". Without it, at least 7 of the 12 things can't be reached.` || !strings.HasPrefix(best.Advice, "Better: replace it with a sign-in that expires") {
		t.Errorf("the best cut says %q, %q", best.Says, best.Advice)
	}
	if got := p.Cuts["ssh-key-2"].Says; got != "SSH key ~/.ssh/id_ed25519. Without it, 3 of the 12 things can't be reached." {
		t.Errorf("the SSH key says %q", got)
	}

	// Left to right: laptop, keys, who each logs in as, what follows, and
	// the unknowns in a column of their own at the far right.
	want := map[string][2]any{
		"machine": {"", 0}, "aws-key-1": {"machine", 1}, "aws-identity-1": {"aws-key-1", 2}, "role-1": {"aws-identity-1", 3},
		"unknown-1": {"role-1", 4}, "unknown-4": {"aws-identity-1", 4}, "github-user-1": {"github-token-1", 2}, "unknown-5": {"github-user-1", 4},
		"host-1": {"ssh-key-2", 2}, "host-2": {"host-1", 3}, "host-3": {"host-1", 3}, "host-4": {"ssh-key-1", 2},
	}
	for _, n := range p.Nodes {
		if w, ok := want[n.ID]; ok && (n.Parent != w[0] || n.Column != w[1]) {
			t.Errorf("%s is under %q in column %d, want %q in %d", n.ID, n.Parent, n.Column, w[0], w[1])
		}
		if n.Unreached {
			t.Errorf("%s is marked as unreached", n.ID)
		}
	}

	// A line for every step. The databases hang under the bastion: the
	// line from the bastion stands for the key's step, says so, and is
	// drawn dashed like it. No second line runs from the key.
	if len(p.Lines) != 18 {
		t.Errorf("%d lines, want 18", len(p.Lines))
	}
	styles := map[string]int{}
	for _, l := range p.Lines {
		styles[l.Style]++
		if l.From == "ssh-key-2" && (l.To == "host-2" || l.To == "host-3") {
			t.Errorf("a line runs from the key to %s as well as from the bastion", l.To)
		}
		if len(l.About) == 0 {
			t.Errorf("the line from %s to %s says nothing", l.From, l.To)
		}
		if l.From == "host-1" && l.To == "host-2" {
			if got := strings.Join(l.About, " | "); got != "SSH key ~/.ssh/id_ed25519 opens db-1.example.com (alias db-1) as ops through bastion.example.com (configured: ~/.ssh/config line 10) | db-1.example.com (alias db-1) as ops is reached through bastion.example.com (alias bastion) as ops (configured: ~/.ssh/config line 6)" {
				t.Errorf("the line to the database says %q", got)
			}
		}
		if l.From == "aws-key-1" && l.To == "aws-identity-1" {
			if got := strings.Join(l.About, " | "); got != `AWS key AKIA…ACME, profile "ci" logs in to account 1111…3333 (guessed: worked out from the key ID)` || l.Style != "dotted" {
				t.Errorf("the line to the identity is %s and says %q", l.Style, got)
			}
		}
		if l.From == "machine" && l.To == "ssh-key-1" {
			if got := strings.Join(l.About, " | "); got != "This laptop holds SSH key ~/.ssh/build_key (found: ~/.ssh/build_key). needs its passphrase" || l.Style != "solid" {
				t.Errorf("the line to the locked key is %s and says %q", l.Style, got)
			}
		}
	}
	// Solid for the four keys found, dashed for what a settings file says,
	// dotted for the five unknowns and the guessed account.
	if styles["solid"] != 4 || styles["dashed"] != 8 || styles["dotted"] != 6 {
		t.Errorf("line styles: %v", styles)
	}
	if got := strings.Join(p.Notes, " "); got != "1 key has unknown reach and may matter more than this shows." {
		t.Errorf("notes: %q", got)
	}

	// Without the demo's mark, and with names replaced.
	shared := rep
	shared.Shared = true
	p = pageOf(t, shared, Options{TeamLink: "https://example.com/team"})
	if p.Banner != "" || p.Footer != "credfall, names replaced. "+FooterLocal || p.Team != "https://example.com/team" {
		t.Errorf("banner %q, footer %q, team %q", p.Banner, p.Footer, p.Team)
	}
	if got := strings.Join(p.Notes, " "); !strings.HasSuffix(got, `Run "credfall" in the terminal for the full list.`) {
		t.Errorf("notes: %q", got)
	}
}

// build makes a report from a small graph written out for a test.
func reportOf(g graph.Graph) report.Report {
	return report.Report{Graph: g, Analysis: graph.Analyse(&g)}
}

func TestPageWording(t *testing.T) {
	// Nothing found: the sentence the text gives, no button.
	var empty graph.Graph
	empty.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	p := pageOf(t, reportOf(empty), Options{})
	if p.Headline != report.NothingFound || p.Subline != "" || p.Best != "" || len(p.Cuts) != 0 {
		t.Errorf("nothing found: %+v", p)
	}
	if strings.Contains(strings.ToLower(p.Headline+p.Subline+p.Footer), "safe") {
		t.Error("the page must never say the user is safe")
	}

	// One key, one known thing: singular, and no "at least".
	one := empty
	one.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "SSH key ~/.ssh/a"})
	one.Add(graph.Node{ID: "h", Type: graph.Host, Label: "a.example.com"})
	one.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found})
	one.Link(graph.Edge{From: "k", To: "h", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens a.example.com"})
	p = pageOf(t, reportOf(one), Options{})
	if p.Headline != "1 key. 1 thing falls." || p.Subline != "Cut one and 1 is protected." || p.Cuts["k"].Says != "SSH key ~/.ssh/a. Without it, the 1 thing can't be reached." {
		t.Errorf("one key: %q / %q / %q", p.Headline, p.Subline, p.Cuts["k"].Says)
	}

	// Two keys that open the same server: no single cut, and each key
	// says that removing it alone doesn't help.
	two := one
	two.Nodes = append([]graph.Node{}, one.Nodes...)
	two.Edges = append([]graph.Edge{}, one.Edges...)
	two.Add(graph.Node{ID: "k2", Type: graph.Credential, Label: "SSH key ~/.ssh/b"})
	two.Link(graph.Edge{From: "machine", To: "k2", Kind: graph.Holds, Confidence: graph.Found})
	two.Link(graph.Edge{From: "k2", To: "h", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens a.example.com"})
	p = pageOf(t, reportOf(two), Options{})
	if p.Headline != "2 keys. 1 thing falls." || p.Subline != "No single cut: each thing is opened by more than one key." || p.Best != "" {
		t.Errorf("two keys: %q / %q / best %q", p.Headline, p.Subline, p.Best)
	}
	if got := p.Cuts["k"]; got.Says != "SSH key ~/.ssh/a. "+report.Redundant || len(got.Falls) != 0 {
		t.Errorf("a key that protects nothing says %q and fades %v", got.Says, got.Falls)
	}

	// A tie is said.
	tie := empty
	tie.Nodes = append([]graph.Node{}, empty.Nodes...)
	for _, k := range []string{"a", "b", "c"} {
		tie.Add(graph.Node{ID: graph.NodeID("k" + k), Type: graph.Credential, Label: "SSH key " + k})
		tie.Add(graph.Node{ID: graph.NodeID("h" + k), Type: graph.Host, Label: k + ".example.com"})
		tie.Link(graph.Edge{From: "machine", To: graph.NodeID("k" + k), Kind: graph.Holds, Confidence: graph.Found})
		tie.Link(graph.Edge{From: graph.NodeID("k" + k), To: graph.NodeID("h" + k), Kind: graph.CanOpen, Confidence: graph.Configured})
	}
	p = pageOf(t, reportOf(tie), Options{})
	if p.Subline != "Cut one and 1 is protected. 2 other keys protect as many." || p.Best != "ka" {
		t.Errorf("a tie: %q, best %q", p.Subline, p.Best)
	}
}

// A server behind a jump host that no key here opens is drawn, marked as
// not counted, and fades with nothing. One that another key opens gets a
// line from that key as well as from the jump host.
func TestPageJumpHosts(t *testing.T) {
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	for _, k := range []string{"k1", "k2", "k3"} {
		g.Add(graph.Node{ID: graph.NodeID(k), Type: graph.Credential, Label: "SSH key " + k})
		g.Link(graph.Edge{From: "machine", To: graph.NodeID(k), Kind: graph.Holds, Confidence: graph.Found})
	}
	for _, h := range []string{"bastion", "db", "nowhere", "lost"} {
		g.Add(graph.Node{ID: graph.NodeID(h), Type: graph.Host, Label: h})
	}
	g.Link(graph.Edge{From: "k1", To: "bastion", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens bastion"})
	g.Link(graph.Edge{From: "bastion", To: "db", Kind: graph.LeadsThrough, Confidence: graph.Configured})
	g.Link(graph.Edge{From: "k2", To: "db", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens db through bastion", Needs: []graph.NodeID{"bastion"}})
	g.Link(graph.Edge{From: "nowhere", To: "lost", Kind: graph.LeadsThrough, Confidence: graph.Configured})
	g.Link(graph.Edge{From: "k3", To: "lost", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens lost through nowhere", Needs: []graph.NodeID{"nowhere"}})
	p := pageOf(t, reportOf(g), Options{})

	at := map[string]node{}
	for _, n := range p.Nodes {
		at[n.ID] = n
	}
	// Every node is drawn but the jump host that no key opens.
	if _, drawn := at["nowhere"]; drawn || len(at) != len(g.Nodes)-1 {
		t.Fatalf("%d of %d nodes are drawn", len(at), len(g.Nodes))
	}
	if n := at["db"]; n.Parent != "bastion" || n.Column != 3 || n.Unreached {
		t.Errorf("db: %+v", n)
	}
	if n := at["lost"]; !n.Unreached || !strings.Contains(strings.Join(n.About, " "), "Not counted") {
		t.Errorf("lost: %+v", n)
	}
	if n := at["lost"]; n.Parent != "k3" {
		t.Errorf("lost is drawn under %q, want its key", n.Parent)
	}
	lines := map[string]line{}
	for _, l := range p.Lines {
		lines[l.From+">"+l.To] = l
	}
	// No line runs from the jump host that isn't drawn. The line from the
	// key names it.
	if _, ok := lines["nowhere>lost"]; ok {
		t.Error("a line runs from a node that isn't drawn")
	}
	if l := lines["k3>lost"]; !strings.Contains(strings.Join(l.About, " "), "opens lost through nowhere") {
		t.Errorf("the line to lost says %q", l.About)
	}
	// The other key's line is drawn, and needs the bastion.
	if l, ok := lines["k2>db"]; !ok || strings.Join(l.Needs, ",") != "bastion" {
		t.Errorf("the line from the second key to db: %+v", l)
	}
	if _, ok := lines["bastion>db"]; !ok {
		t.Error("no line from the bastion to db")
	}
	// Cutting either key protects db, and the page fades it for both.
	for _, k := range []string{"k1", "k2"} {
		if got := strings.Join(p.Cuts[k].Falls, " "); !strings.Contains(got, "db") {
			t.Errorf("cutting %s fades %q, want db in it", k, got)
		}
	}
	// The two servers that can't be reached are not among the things.
	if p.Headline != "3 keys. 2 things fall." {
		t.Errorf("headline %q", p.Headline)
	}
}

// More than 40 nodes: things of one type under one parent become one box.
func TestPageGroups(t *testing.T) {
	make := func(roles int) page {
		var g graph.Graph
		g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
		g.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "AWS key"})
		g.Add(graph.Node{ID: "i", Type: graph.Identity, Label: "AWS identity"})
		g.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found})
		g.Link(graph.Edge{From: "k", To: "i", Kind: graph.LogsInAs, Confidence: graph.Guessed})
		for r := 0; r < roles; r++ {
			role, unknown := graph.NodeID(fmt.Sprintf("role-%d", r)), graph.NodeID(fmt.Sprintf("unknown-%d", r))
			g.Add(graph.Node{ID: role, Type: graph.Role, Label: string(role)})
			g.Add(graph.Node{ID: unknown, Type: graph.Unknown, Label: "whatever it can do"})
			g.Link(graph.Edge{From: "i", To: role, Kind: graph.CanBecome, Confidence: graph.Configured})
			g.Link(graph.Edge{From: role, To: unknown, Kind: graph.CanOpen, Confidence: graph.Guessed})
		}
		for h := 0; h < 2; h++ {
			host := graph.NodeID(fmt.Sprintf("host-%d", h))
			g.Add(graph.Node{ID: host, Type: graph.Host, Label: string(host)})
			g.Link(graph.Edge{From: "k", To: host, Kind: graph.CanOpen, Confidence: graph.Configured})
		}
		return pageOf(t, reportOf(g), Options{})
	}

	// 3 + 18×2 + 2 = 41 nodes.
	p := make(18)
	if len(p.Nodes) != 41 || len(p.Groups) != 1 {
		t.Fatalf("%d nodes, %d groups", len(p.Nodes), len(p.Groups))
	}
	var id string
	for gid, g := range p.Groups {
		id = gid
		if g.Label != "18 roles" || g.Parent != "i" {
			t.Errorf("group: %+v", g)
		}
	}
	in := 0
	for _, n := range p.Nodes {
		switch {
		case n.Type == "role" && n.Group == id:
			in++
		case n.Group != "":
			// Two servers are too few for a group, and an unknown hangs
			// under its role.
			t.Errorf("%s (%s) is in a group", n.ID, n.Type)
		}
	}
	if in != 18 {
		t.Errorf("%d roles are in the group, want 18", in)
	}

	// 40 nodes: nothing is grouped.
	if p := make(17); len(p.Nodes) != 39 || len(p.Groups) != 0 {
		t.Errorf("%d nodes, %d groups", len(p.Nodes), len(p.Groups))
	}
}

// A line that stands for several steps is drawn as the least sure of them,
// whatever their order.
func TestPageLineIsAsSureAsItsWeakestStep(t *testing.T) {
	for _, order := range [][2]graph.Confidence{{graph.Guessed, graph.Configured}, {graph.Configured, graph.Guessed}} {
		var g graph.Graph
		g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
		g.Add(graph.Node{ID: "bastion", Type: graph.Host, Label: "bastion"})
		g.Add(graph.Node{ID: "db", Type: graph.Host, Label: "db"})
		g.Link(graph.Edge{From: "bastion", To: "db", Kind: graph.LeadsThrough, Confidence: graph.Configured})
		for i, k := range []graph.NodeID{"k1", "k2"} {
			g.Add(graph.Node{ID: k, Type: graph.Credential, Label: "SSH key " + string(k)})
			g.Link(graph.Edge{From: "machine", To: k, Kind: graph.Holds, Confidence: graph.Found})
			g.Link(graph.Edge{From: k, To: "bastion", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens bastion"})
			g.Link(graph.Edge{From: k, To: "db", Kind: graph.CanOpen, Confidence: order[i], Label: "opens db through bastion", Needs: []graph.NodeID{"bastion"}})
		}
		p := pageOf(t, reportOf(g), Options{})
		found := false
		for _, l := range p.Lines {
			if l.From == "bastion" && l.To == "db" {
				found = true
				if l.Style != "dotted" || len(l.About) != 3 {
					t.Errorf("steps %v: the line is %s and says %d things, want dotted and 3", order, l.Style, len(l.About))
				}
			}
		}
		if !found {
			t.Errorf("steps %v: no line from the bastion to db", order)
		}
	}
}

// Two ways from one key to one server are one line, which says both, and
// is drawn as the surer of the two.
func TestPageTwoWaysAreOneLine(t *testing.T) {
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	g.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "SSH key k"})
	g.Add(graph.Node{ID: "k2", Type: graph.Credential, Label: "SSH key k2"})
	g.Add(graph.Node{ID: "jump", Type: graph.Host, Label: "jump"})
	g.Add(graph.Node{ID: "db", Type: graph.Host, Label: "db"})
	g.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found})
	g.Link(graph.Edge{From: "machine", To: "k2", Kind: graph.Holds, Confidence: graph.Found})
	g.Link(graph.Edge{From: "k2", To: "jump", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens jump"})
	g.Link(graph.Edge{From: "jump", To: "db", Kind: graph.LeadsThrough, Confidence: graph.Configured})
	g.Link(graph.Edge{From: "k", To: "db", Kind: graph.CanOpen, Confidence: graph.Guessed, Label: "would be tried for db"})
	g.Link(graph.Edge{From: "k", To: "db", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens db through jump", Needs: []graph.NodeID{"jump"}})
	p := pageOf(t, reportOf(g), Options{})
	n := 0
	for _, l := range p.Lines {
		if l.From == "k" && l.To == "db" {
			n++
			says := strings.Join(l.About, " | ")
			if l.Style != "dashed" || len(l.Needs) != 0 || !strings.Contains(says, "would be tried for db") || !strings.Contains(says, "opens db through jump") {
				t.Errorf("the line is %s, needs %v, and says %q", l.Style, l.Needs, says)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d lines from the key to db, want 1", n)
	}
}

// Servers that are set to jump through each other can't be reached. Each
// is drawn under its key, as not counted, with no line between them.
func TestPageServersThatJumpThroughEachOther(t *testing.T) {
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	g.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "SSH key k"})
	g.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found})
	g.Add(graph.Node{ID: "one", Type: graph.Host, Label: "one"})
	g.Add(graph.Node{ID: "two", Type: graph.Host, Label: "two"})
	g.Add(graph.Node{ID: "web", Type: graph.Host, Label: "web"})
	g.Link(graph.Edge{From: "k", To: "web", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens web"})
	g.Link(graph.Edge{From: "two", To: "one", Kind: graph.LeadsThrough, Confidence: graph.Configured})
	g.Link(graph.Edge{From: "one", To: "two", Kind: graph.LeadsThrough, Confidence: graph.Configured})
	g.Link(graph.Edge{From: "k", To: "one", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens one through two", Needs: []graph.NodeID{"two"}})
	g.Link(graph.Edge{From: "k", To: "two", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens two through one", Needs: []graph.NodeID{"one"}})
	p := pageOf(t, reportOf(g), Options{})
	if p.Headline != "1 key. 1 thing falls." {
		t.Errorf("headline %q", p.Headline)
	}
	at := map[string]node{}
	for _, n := range p.Nodes {
		at[n.ID] = n
	}
	for _, id := range []string{"one", "two"} {
		if n, ok := at[id]; !ok || !n.Unreached || n.Parent != "k" || n.Column != 2 {
			t.Errorf("%s: drawn %v, %+v", id, ok, n)
		}
	}
	for _, l := range p.Lines {
		if (l.From == "one" || l.From == "two") && (l.To == "one" || l.To == "two") {
			t.Errorf("a line runs from %s to %s", l.From, l.To)
		}
	}
	if got := strings.Join(p.Cuts["k"].Falls, " "); strings.Contains(got, "one") || strings.Contains(got, "two") || !strings.Contains(got, "web") {
		t.Errorf("cutting the key fades %q", got)
	}
}

// Servers that aren't counted are folded apart from those that are, and
// their box says so. No box mixes the two.
func TestPageGroupsKeepUncountedServersApart(t *testing.T) {
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	g.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "SSH key k"})
	g.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found})
	for h := 0; h < 40; h++ {
		id := graph.NodeID(fmt.Sprintf("web-%d", h))
		g.Add(graph.Node{ID: id, Type: graph.Host, Label: string(id)})
		g.Link(graph.Edge{From: "k", To: id, Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens it"})
	}
	g.Add(graph.Node{ID: "gone", Type: graph.Host, Label: "gone"})
	for h := 0; h < 4; h++ {
		id := graph.NodeID(fmt.Sprintf("far-%d", h))
		g.Add(graph.Node{ID: id, Type: graph.Host, Label: string(id)})
		g.Link(graph.Edge{From: "gone", To: id, Kind: graph.LeadsThrough, Confidence: graph.Configured})
		g.Link(graph.Edge{From: "k", To: id, Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens it through gone", Needs: []graph.NodeID{"gone"}})
	}
	p := pageOf(t, reportOf(g), Options{})
	if p.Headline != "1 key. 40 things fall." || len(p.Groups) != 2 {
		t.Fatalf("headline %q, %d groups", p.Headline, len(p.Groups))
	}
	labels := map[string]bool{}
	for id, gr := range p.Groups {
		labels[fmt.Sprintf("%s/%v", gr.Label, gr.Unreached)] = true
		for _, n := range p.Nodes {
			if n.Group == id && n.Unreached != gr.Unreached {
				t.Errorf("%s is in the group %q", n.ID, gr.Label)
			}
		}
	}
	if !labels["40 servers/false"] || !labels["4 servers/true"] {
		t.Errorf("groups: %v", labels)
	}
	// Every counted server falls with the key, so its box can fade whole.
	if len(p.Cuts["k"].Falls) != 40 {
		t.Errorf("cutting the key fades %d nodes, want 40", len(p.Cuts["k"].Falls))
	}
}

// The program that opens the browser is given the address and nothing else.
func TestOpener(t *testing.T) {
	const address = "http://127.0.0.1:1/?t=x"
	for system, want := range map[string]string{"darwin": "/usr/bin/open", "linux": "xdg-open"} {
		name, args, ok := opener(system, address)
		if !ok || name != want || len(args) != 1 || args[0] != address {
			t.Errorf("%s: %q %q", system, name, args)
		}
	}
	for _, system := range []string{"windows", "plan9", ""} {
		if name, args, ok := opener(system, address); ok || name != "" || args != nil {
			t.Errorf("%q: %q %q", system, name, args)
		}
	}
}

// Names with markup in them reach the page as text. Nothing in the data is
// a raw "<", ">" or "&", and no control character survives.
func TestPageDataIsEscaped(t *testing.T) {
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	evil := `<script>alert(1)</script><img src=x onerror=alert(2)>&amp;"'`
	g.Add(graph.Node{ID: "k", Type: graph.Credential, Label: "SSH key " + evil, Details: []graph.Detail{{Text: evil}}, Advice: evil})
	g.Add(graph.Node{ID: "h", Type: graph.Host, Label: evil})
	g.Link(graph.Edge{From: "machine", To: "k", Kind: graph.Holds, Confidence: graph.Found, Source: graph.Source{Path: evil}, Conditions: []string{evil}})
	g.Link(graph.Edge{From: "k", To: "h", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens " + evil, Source: graph.Source{Note: evil, Env: evil}})
	rep := reportOf(g)
	rep.CouldntCheck, rep.NotUsable, rep.HeldElsewhere, rep.Hardware = []string{evil}, []string{evil}, []string{evil}, []string{evil}
	data, err := Data(rep, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<", ">", "&"} {
		if bytes.Contains(data, []byte(bad)) {
			t.Errorf("the data holds a raw %q", bad)
		}
	}
	// The name is all there, as text.
	p := pageOf(t, rep, Options{})
	if p.Nodes[1].Label != "SSH key "+evil || p.Cuts["k"].Advice != evil {
		t.Errorf("the name didn't survive as text: %q", p.Nodes[1].Label)
	}
}

// ---- the page itself, run ----

// needJS, when set, turns a missing JavaScript engine from a skip into a
// failure. CI sets it.
const needJS = "CREDFALL_NEED_JS"

// engine finds something that runs JavaScript: node, or the engine that
// comes with macOS.
func engine(t *testing.T) string {
	t.Helper()
	if path, err := exec.LookPath("node"); err == nil {
		return path
	}
	const jsc = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
	if _, err := os.Stat(jsc); err == nil {
		return jsc
	}
	if os.Getenv(needJS) != "" {
		t.Fatal("a JavaScript engine is needed for this test, and none was found")
	}
	t.Skip("no JavaScript engine was found")
	return ""
}

// runPage runs a page script on some data, in a stand-in for the browser,
// then presses the buttons. It returns what the checks print.
func runPage(t *testing.T, with string, script []byte, name string, data []byte) string {
	t.Helper()
	var all bytes.Buffer
	for _, part := range []string{"testdata/dom.js"} {
		b, err := os.ReadFile(part)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(b)
	}
	fmt.Fprintf(&all, "\nglobalThis.DATA = %s;\nglobalThis.CASE = %q;\n", data, name)
	all.Write(script)
	checks, err := os.ReadFile("testdata/checks.js")
	if err != nil {
		t.Fatal(err)
	}
	all.WriteString("\n")
	all.Write(checks)
	file := filepath.Join(t.TempDir(), "page-test.js")
	if err := os.WriteFile(file, all.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, with, file).CombinedOutput()
	if err != nil {
		return "FAIL: the script didn't run: " + err.Error() + "\n" + string(out)
	}
	return string(out)
}

// groupsForThePage is a picture with three groups: 45 servers of which the
// best cut protects 44, three that fall whole, and three that aren't counted.
func groupsForThePage(t *testing.T) []byte {
	t.Helper()
	var g graph.Graph
	g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	for _, k := range []graph.NodeID{"k1", "k2", "k3"} {
		g.Add(graph.Node{ID: k, Type: graph.Credential, Label: "SSH key " + string(k), Advice: "Better: advice for " + string(k) + "."})
		g.Link(graph.Edge{From: "machine", To: k, Kind: graph.Holds, Confidence: graph.Found})
	}
	for h := 0; h < 45; h++ {
		id := graph.NodeID(fmt.Sprintf("web-%d", h))
		g.Add(graph.Node{ID: id, Type: graph.Host, Label: string(id) + ".example.com"})
		c := graph.Guessed
		if h == 0 {
			c = graph.Configured
		}
		g.Link(graph.Edge{From: "k1", To: id, Kind: graph.CanOpen, Confidence: c, Label: "opens it"})
	}
	// The first of them is opened by a second key too.
	g.Link(graph.Edge{From: "k2", To: "web-0", Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens it"})
	g.Add(graph.Node{ID: "gone", Type: graph.Host, Label: "gone"})
	for h := 0; h < 3; h++ {
		db, far := graph.NodeID(fmt.Sprintf("db-%d", h)), graph.NodeID(fmt.Sprintf("far-%d", h))
		g.Add(graph.Node{ID: db, Type: graph.Host, Label: string(db)})
		g.Link(graph.Edge{From: "k3", To: db, Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens it"})
		g.Add(graph.Node{ID: far, Type: graph.Host, Label: string(far)})
		g.Link(graph.Edge{From: "gone", To: far, Kind: graph.LeadsThrough, Confidence: graph.Configured})
		g.Link(graph.Edge{From: "k3", To: far, Kind: graph.CanOpen, Confidence: graph.Configured, Label: "opens it through gone", Needs: []graph.NodeID{"gone"}})
	}
	data, err := Data(reportOf(g), Options{})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// "Cut this" works: the page's own script is run on the demo and on a
// picture with groups, and its button, boxes, lines and keys are pressed.
// What must happen is written in testdata/checks.js.
func TestThePageCutsAndRestores(t *testing.T) {
	with := engine(t)
	script, err := assets.ReadFile("assets/page.js")
	if err != nil {
		t.Fatal(err)
	}
	demoData, err := Data(demo.Report(), Options{Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{"demo": demoData, "groups": groupsForThePage(t)}
	passed := regexp.MustCompile(`^ok (\d+)\n$`)
	for name, data := range cases {
		out := runPage(t, with, script, name, data)
		m := passed.FindStringSubmatch(out)
		if m == nil {
			t.Errorf("%s:\n%s", name, out)
			continue
		}
		// Not a pass with nothing checked.
		if n, _ := strconv.Atoi(m[1]); n < 40 {
			t.Errorf("%s: only %d checks ran", name, n)
		}
	}

	// The check on the check: a script that is broken in one place fails.
	for what, change := range map[string][2]string{
		"nothing fades":                 {"n.el.classList.toggle('fallen', fell(n) && n.id !== cutId);", "n.el.classList.toggle('fallen', false);"},
		"Escape does nothing":           {"ev.key === 'Escape'", "ev.key === 'F13'"},
		"Enter and Space do nothing":    {"ev.key === 'Enter' || ev.key === ' '", "ev.key === 'F13'"},
		"a group fades whole or not":    {"n.el.classList.toggle('partly', k > 0 && k < n.members.length);", ""},
		"a group's line is its first":   {"if (RANK[l.style] < RANK[f.line.style]) {", "if (false) {"},
		"a redraw drops the keyboard":   {"if (focusId) {\n      focusOn(focusId);\n    }", ""},
		"the advice is not shown":       {"lines.push(c.advice);", ""},
		"the button keeps its label":    {"(on ? 'Restore: ' : 'Cut this: ')", "'Cut this: '"},
		"the sentence stays the same":   {"subline.textContent = cutId ? data.cuts[cutId].says : data.subline;", "subline.textContent = data.subline;"},
		"lines never fade":              {"l.el.classList.toggle('fallen', falls);", ""},
		"a click on a key cuts nothing": {"setCut(cutId === n.id ? null : n.id);", ""},
	} {
		if !bytes.Contains(script, []byte(change[0])) {
			t.Errorf("%s: page.js no longer holds %q, so this check needs rewriting", what, change[0])
			continue
		}
		broken := bytes.Replace(script, []byte(change[0]), []byte(change[1]), 1)
		caught := false
		for name, data := range cases {
			if out := runPage(t, with, broken, name, data); strings.Contains(out, "FAIL") {
				caught = true
			}
		}
		if !caught {
			t.Errorf("with %s, the checks still pass", what)
		}
	}
}
