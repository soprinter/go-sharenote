package snp07_test

import (
	"crypto/sha256"
	"time"
)

// merkle is SHA-256d: a transaction id, a one-transaction merkle root, a block hash.
func merkle(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return sha256.Sum256(h[:])
}

func nowT() time.Time { return time.Unix(1_800_000_000, 0) }

func dur(i int) time.Duration { return time.Duration(i) }
