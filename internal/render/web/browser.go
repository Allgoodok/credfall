package web

import (
	"errors"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

// opener returns the program that shows an address in the user's browser on
// a system, and what it is given: the address and nothing else.
func opener(system, address string) (name string, args []string, ok bool) {
	switch system {
	case "darwin":
		return "/usr/bin/open", []string{address}, true
	case "linux":
		return "xdg-open", []string{address}, true
	}
	return "", nil, false
}

// Open asks the system to show an address in the user's browser. It is the
// only place where credfall starts another program.
//
// It returns an error when no browser could be started, so that the caller
// can print the address instead.
func Open(address string) error {
	name, args, ok := opener(runtime.GOOS, address)
	if !ok {
		return errors.New("no known way to open a browser here")
	}
	cmd := exec.Command(name, args...)
	// A group of its own: Ctrl-C in the terminal is for credfall, and must
	// not reach a browser that the opener starts.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// The opener normally hands over to the browser and exits at once. If
	// it fails, it fails quickly. One that is still running after a moment
	// has started a browser itself.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		return nil
	}
}
