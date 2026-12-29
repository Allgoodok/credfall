//go:build !race

package text_test

// slow is true when the race detector is on. It makes everything several
// times slower, so limits on time are not checked then.
const slow = false
