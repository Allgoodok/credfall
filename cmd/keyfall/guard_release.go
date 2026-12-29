//go:build !sandbox

package main

// requireHome is false in release builds. See guard_sandbox.go.
const requireHome = false
