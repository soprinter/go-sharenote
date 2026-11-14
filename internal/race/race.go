//go:build race

// Package race reports whether the race detector is on: it makes sync.Pool drop items at random, so allocation
// tests of pooled code run only without it.
package race

// Enabled is true under -race.
const Enabled = true
