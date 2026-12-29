//go:build sandbox

package main

// requireHome makes --home mandatory. Builds made during development use the
// sandbox tag, so that a bare "credfall" can never scan a real home directory
// by mistake.
const requireHome = true
