// Command credfall shows what an attacker could reach with the credentials on
// one laptop.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allgoodok/credfall/internal/clean"
	"github.com/Allgoodok/credfall/internal/render/text"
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
  credfall version

  --home PATH         use another home directory
  --json              machine-readable result
  --share             replace all real names, for screenshots
  --verbose           include ignored items and reasons
`

func main() {
	os.Exit(run(os.Args[1:], environ(), os.Stdout, os.Stderr))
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

func run(args []string, env map[string]string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "scan":
		return runScan(args, env, stdout, stderr)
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

func runScan(args []string, env map[string]string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("credfall scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	homeFlag := fs.String("home", "", "use another home directory")
	verbose := fs.Bool("verbose", false, "include ignored items and reasons")
	asJSON := fs.Bool("json", false, "machine-readable result")
	shared := fs.Bool("share", false, "replace all real names, for screenshots")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "credfall: %s\n\n%s", clean.Text(err.Error()), usage)
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "credfall: unexpected argument %q\n\n%s", clean.Text(fs.Arg(0)), usage)
		return exitUsage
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
