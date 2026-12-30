package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

//go:embed assets/index.html assets/page.css assets/page.js
var assets embed.FS

// IdleTimeout is how long the server waits for a request before it stops.
const IdleTimeout = 10 * time.Minute

// cookieName names the cookie that the one-time token is swapped for.
const cookieName = "credfall"

// policy lets the page load its own script, style and data, and nothing
// else: nothing from outside, nothing inline, no frame around it.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Fixed answers. None repeats anything from the request.
const (
	wrongHost   = "credfall answers only at the address it printed.\n"
	wrongMethod = "credfall only answers GET.\n"
	usedToken   = "This address worked once, and it has been used. If that wasn't you, another program on this machine got there first: stop credfall, and run it again with --no-open.\n"
	noCookie    = "Open the address the command printed. Run the command again if it was used already.\n"
	notFound    = "There is nothing at this address.\n"
)

// Server serves one result, from memory, to this laptop.
//
// The result is a map of what the laptop can reach, so nothing is written
// to disk and nothing but the browser the user opened gets to read it:
//
//   - It listens on 127.0.0.1 only, on a port the system picks.
//   - The address it gives holds a random token that works once. The first
//     request swaps it for a cookie that scripts can't read and that no
//     other site can make the browser send.
//   - A request whose Host header is not that exact address is refused, so
//     a web page can't reach the server through a name that points here.
//   - Only GET is answered.
type Server struct {
	listener net.Listener
	// host is the address and port a request must name.
	host    string
	token   string
	session string
	files   map[string]file

	// prefix is the folder the page is served from, with a slash at each
	// end. It is random, and the cookie is tied to it, so that the browser
	// sends the cookie to no other server on this laptop: browsers keep
	// cookies for 127.0.0.1 apart by path, and not by port.
	prefix string

	mu   sync.Mutex
	used bool
	// touched is told of every request that was let in, to put off the
	// idle stop.
	touched chan struct{}
}

type file struct {
	kind string
	body []byte
}

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Listen starts listening on this laptop for the page that shows data. It
// never listens on an address another machine could reach.
func Listen(data []byte) (*Server, error) {
	// "tcp4" and the address written out, so that Go looks nothing up. And
	// no Multipath TCP: to find out whether the machine has it, Go on Linux
	// first probes for IPv6 by opening IPv6 sockets, and this program is to
	// open one IPv4 socket and nothing else.
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{listener: l, host: l.Addr().String(), touched: make(chan struct{}, 1)}
	var folder string
	if s.token, err = random(); err == nil {
		if s.session, err = random(); err == nil {
			folder, err = random()
		}
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	s.prefix = "/" + folder[:32] + "/"
	s.files = map[string]file{s.prefix + "data.json": {"application/json", data}}
	for name, f := range map[string]file{
		"":         {"text/html; charset=utf-8", nil},
		"page.css": {"text/css; charset=utf-8", nil},
		"page.js":  {"text/javascript; charset=utf-8", nil},
	} {
		from := "assets/" + name
		if name == "" {
			from = "assets/index.html"
		}
		if f.body, err = assets.ReadFile(from); err != nil {
			l.Close()
			return nil, err
		}
		s.files[s.prefix+name] = f
	}
	return s, nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.listener.Addr() }

// URL is the address to open. It works once.
func (s *Server) URL() string {
	return "http://" + s.host + "/?t=" + url.QueryEscape(s.token)
}

func same(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func refuse(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(text))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", policy)
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")

	// The exact address and port, or nothing. A name that resolves to this
	// laptop is still the wrong address.
	if r.Host != s.host {
		refuse(w, http.StatusForbidden, wrongHost)
		return
	}
	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		refuse(w, http.StatusMethodNotAllowed, wrongMethod)
		return
	}

	if q := r.URL.Query(); q.Has("t") {
		s.mu.Lock()
		ok := !s.used && r.URL.Path == "/" && same(q.Get("t"), s.token)
		if ok {
			s.used = true
		}
		s.mu.Unlock()
		if !ok {
			refuse(w, http.StatusForbidden, usedToken)
			return
		}
		s.touch()
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.session, Path: s.prefix, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		// On to the address without the token, so that it isn't left in
		// the address bar or the history.
		h.Set("Location", s.prefix)
		w.WriteHeader(http.StatusSeeOther)
		return
	}

	if c, err := r.Cookie(cookieName); err != nil || !same(c.Value, s.session) {
		refuse(w, http.StatusForbidden, noCookie)
		return
	}
	s.touch()
	f, ok := s.files[r.URL.Path]
	if !ok {
		refuse(w, http.StatusNotFound, notFound)
		return
	}
	h.Set("Content-Type", f.kind)
	w.Write(f.body)
}

// touch notes a request that was let in. A request that was refused doesn't
// count: nobody was shown the picture.
func (s *Server) touch() {
	select {
	case s.touched <- struct{}{}:
	default:
	}
}

// Serve answers requests until the context ends or nobody has been shown
// anything for the idle time. It reports whether it stopped for being idle.
func (s *Server) Serve(ctx context.Context, idle time.Duration) (idled bool, err error) {
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.ServeHTTP(w, r) }),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Without this, Go answers "OPTIONS *" by itself, before the
		// checks above.
		DisableGeneralOptionsHandler: true,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(s.listener) }()

	timer := time.NewTimer(idle)
	defer timer.Stop()
wait:
	for {
		select {
		case err := <-done:
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			return false, err
		case <-ctx.Done():
			break wait
		case <-s.touched:
			timer.Reset(idle)
		case <-timer.C:
			idled = true
			break wait
		}
	}
	stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv.Shutdown(stop) != nil {
		srv.Close()
	}
	return idled, nil
}

// Close stops listening. It is for a server that never served.
func (s *Server) Close() error { return s.listener.Close() }
