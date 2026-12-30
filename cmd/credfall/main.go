// Command credfall shows what an attacker could reach with the credentials on
// one laptop.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Allgoodok/credfall/internal/clean"
	"github.com/Allgoodok/credfall/internal/demo"
	"github.com/Allgoodok/credfall/internal/render/text"
	"github.com/Allgoodok/credfall/internal/render/web"
	"github.com/Allgoodok/credfall/internal/report"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/share"
)

var version = "0.1.0-dev"

// Exit codes. Finding keys is not an error.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usage = `credfall shows what falls next if someone gets into this laptop.

  credfall            same as credfall scan
  credfall scan       text result in the terminal
  credfall map        the picture, in the browser
  credfall demo       an invented company, as text and picture; reads nothing
  credfall version

  --home PATH         use another home directory
  --json              machine-readable result, for scan
  --share             replace all real names, for screenshots
  --verbose           include ignored items and reasons
  --no-open           map and demo: print the address of the picture,
                      and don't start a browser

The picture is served from this laptop to this laptop only, and from
memory: nothing is written to disk and nothing leaves the machine.
`

// teamLink is the address of the page about the team version, shown in the
// footer of the picture when it is set.
const teamLink = ""

// These are variables so that tests can stand in for the browser and the
// clock. Nothing else changes them.
var (
	openBrowser = web.Open
	idleTimeout = web.IdleTimeout
)

func main() {
	os.Exit(runContext(context.Background(), os.Args[1:], environ(), os.Stdout, os.Stderr))
}

// environ returns the process environment as a map. It is read here and
// nowhere else, so that everything below takes its environment as a value.
func environ() map[string]string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	return env
}

// run runs a command that ends by itself.
func run(args []string, env map[string]string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, env, stdout, stderr)
}

// runContext runs a command. The context stops "map" and "demo", which
// otherwise serve the picture until nobody has asked for it for a while.
func runContext(ctx context.Context, args []string, env map[string]string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "scan", "map":
		return runScan(ctx, cmd, args, env, stdout, stderr)
	case "demo":
		return runDemo(ctx, args, env, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "credfall", version)
		return exitOK
	case "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "credfall: unknown command %q\n\n%s", clean.Text(cmd), usage)
	return exitUsage
}

// jsonWarning goes to stderr with every JSON result. The JSON is plain
// text, and a program that reads it may keep it.
const jsonWarning = "credfall: this result says what the laptop can reach. Treat it as sensitive.\n"

// flags reads the flags of one command. It returns false, and the exit
// code, when the command should go no further.
func flags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK, false
		}
		fmt.Fprintf(stderr, "credfall: %s\n\n%s", clean.Text(err.Error()), usage)
		return exitUsage, false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "credfall: unexpected argument %q\n\n%s", clean.Text(fs.Arg(0)), usage)
		return exitUsage, false
	}
	return exitOK, true
}

// runScan runs "scan" and "map": both scan, and differ in how they show
// the result.
func runScan(ctx context.Context, cmd string, args []string, env map[string]string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("credfall "+cmd, flag.ContinueOnError)
	homeFlag := fs.String("home", "", "use another home directory")
	shared := fs.Bool("share", false, "replace all real names, for screenshots")
	verbose, asJSON, noOpen := new(bool), new(bool), new(bool)
	if cmd == "map" {
		noOpen = fs.Bool("no-open", false, "print the address and don't start a browser")
	} else {
		verbose = fs.Bool("verbose", false, "include ignored items and reasons")
		asJSON = fs.Bool("json", false, "machine-readable result")
	}
	if code, ok := flags(fs, args, stdout, stderr); !ok {
		return code
	}

	homeGiven := false
	fs.Visit(func(f *flag.Flag) { homeGiven = homeGiven || f.Name == "home" })
	if homeGiven && *homeFlag == "" {
		// An empty value, as from an unset shell variable, must never fall
		// through to the real home directory.
		fmt.Fprintf(stderr, "credfall: --home needs a directory\n\n%s", usage)
		return exitUsage
	}

	var home scan.Home
	switch {
	case homeGiven:
		// An invented home directory. The environment is ignored, or a test
		// would pick up settings from the real machine.
		home = scan.Home{Dir: *homeFlag, Env: map[string]string{}, Confined: true}
	case requireHome:
		fmt.Fprintln(stderr, "credfall: this build scans only a directory given with --home")
		return exitUsage
	default:
		dir := env["HOME"]
		if dir == "" {
			var err error
			if dir, err = os.UserHomeDir(); err != nil {
				fmt.Fprintln(stderr, "credfall: can't find the home directory. Give one with --home")
				return exitFailed
			}
		}
		home = scan.Home{Dir: dir, Env: env}
	}
	abs, err := filepath.Abs(home.Dir)
	if err != nil {
		fmt.Fprintf(stderr, "credfall: %s isn't a usable path\n", clean.Text(home.Dir))
		return exitFailed
	}
	home.Dir = abs
	if fi, err := os.Stat(home.Dir); err != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "credfall: %s isn't a directory\n", clean.Text(home.Dir))
		return exitFailed
	}

	if os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "credfall: running as administrator isn't needed. Continuing.")
	}

	res := finders.Run(home, time.Now())
	rep := report.Build(res)
	if *shared {
		// Names are replaced in what was found, before anything is worded,
		// so no way of showing the result can let one through. The report
		// with real names only says which cut is best.
		rep = report.Replaced(rep, report.Build(share.Apply(res)))
	}
	if cmd == "map" {
		return show(ctx, rep, web.Options{TeamLink: teamLink}, *noOpen, stdout, stderr)
	}
	if *asJSON {
		fmt.Fprint(stderr, jsonWarning)
		if err := text.JSON(stdout, rep); err != nil {
			fmt.Fprintln(stderr, "credfall: the result couldn't be written")
			return exitFailed
		}
		return exitOK
	}
	text.Print(stdout, rep, text.Options{Verbose: *verbose, Color: wantColor(env, stdout)})
	return exitOK
}

// runDemo shows the invented company, as text and as the picture. It reads
// no file and no part of the environment but the colour settings.
func runDemo(ctx context.Context, args []string, env map[string]string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("credfall demo", flag.ContinueOnError)
	noOpen := fs.Bool("no-open", false, "print the address and don't start a browser")
	if code, ok := flags(fs, args, stdout, stderr); !ok {
		return code
	}
	rep := demo.Report()
	fmt.Fprintf(stdout, "%s\n\n", web.DemoBanner)
	text.Print(stdout, rep, text.Options{Color: wantColor(env, stdout)})
	fmt.Fprintln(stdout)
	return show(ctx, rep, web.Options{Demo: true, TeamLink: teamLink}, *noOpen, stdout, stderr)
}

// show serves the picture of a result until the context ends or nobody has
// asked for it for a while. Nothing is written to disk.
func show(ctx context.Context, rep report.Report, opts web.Options, noOpen bool, stdout, stderr io.Writer) int {
	data, err := web.Data(rep, opts)
	if err != nil {
		fmt.Fprintln(stderr, "credfall: the picture couldn't be made")
		return exitFailed
	}
	srv, err := web.Listen(data)
	if err != nil {
		fmt.Fprintln(stderr, "credfall: the picture couldn't be served on this laptop")
		return exitFailed
	}

	// From here on, Ctrl-C stops the server. Before this point it ends the
	// program at once, as it does for a scan.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Serve first, so that the page is there when the browser asks.
	type end struct {
		idled bool
		err   error
	}
	served := make(chan end, 1)
	go func() {
		idled, err := srv.Serve(ctx, idleTimeout)
		served <- end{idled, err}
	}()

	if noOpen || ctx.Err() != nil || openBrowser(srv.URL()) != nil {
		fmt.Fprintf(stdout, "The picture is at:\n\n  %s\n\nThe address works once, and only from this laptop.\n", srv.URL())
	} else {
		fmt.Fprintln(stdout, "The picture is open in your browser, served from this laptop to this laptop only.")
		fmt.Fprintln(stdout, "If no page appeared, stop this and run it again with --no-open.")
	}
	fmt.Fprintf(stdout, "Press Ctrl-C to stop. It stops by itself after %s without use.\n", wait(idleTimeout))
	switch e := <-served; {
	case e.err != nil:
		fmt.Fprintln(stderr, "credfall: the picture stopped being served")
		return exitFailed
	case e.idled:
		fmt.Fprintln(stdout, "Stopped: nobody asked for the picture for a while.")
	default:
		fmt.Fprintln(stdout, "Stopped.")
	}
	return exitOK
}

// wait words a length of time, as in "10 minutes".
func wait(d time.Duration) string {
	if d >= time.Minute {
		return report.Plural(int(d/time.Minute), "minute")
	}
	return report.Plural(int(d/time.Second), "second")
}

// wantColor reports whether the result should be coloured: only when it goes
// to a terminal, and never when NO_COLOR is set (see no-color.org) or the
// terminal says it can't show colour.
//
// "A terminal" means a character device, which also covers /dev/null. That
// needs no extra package, and colour codes sent there harm nothing.
func wantColor(env map[string]string, out io.Writer) bool {
	if env["NO_COLOR"] != "" || env["TERM"] == "dumb" {
		return false
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
