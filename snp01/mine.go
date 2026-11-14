package snp01

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrMineAlgorithm is returned by Mine for an algorithm whose H is not a hash of the record.
var ErrMineAlgorithm = errors.New("snp01: Mine handles the base algorithms only (sha256d, scrypt)")

// Mine searches an 8-byte big-endian nonce, from start up, until the record clears its Z-bit's target, and returns
// the record's bytes. r's Nonce is ignored. It is a simple single-threaded minter for the base algorithms; merged
// notes are mined over a parent header (SNP-02).
func Mine(ctx context.Context, r Record, start uint64) ([]byte, error) {
	alg, ok := Lookup(r.Algorithm)
	if !ok {
		return nil, ErrAlgorithmUnknown
	}
	h, ok := alg.(hashAlgorithm)
	if !ok {
		return nil, ErrMineAlgorithm
	}
	r.Nonce = make([]byte, 8)
	buf, err := r.MarshalBinary()
	if err != nil {
		return nil, err
	}
	nonce := buf[len(buf)-8:]
	var hash [32]byte
	for n := start; ; n++ {
		if n&0xFFFF == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		binary.BigEndian.PutUint64(nonce, n)
		h.hash(&hash, buf)
		if WorkMeets(&hash, r.ZBit) {
			return buf, nil
		}
		if n == ^uint64(0) {
			return nil, fmt.Errorf("snp01: nonce space exhausted")
		}
	}
}
