package snp07

import (
	"errors"
	"math/big"

	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
)

// ErrBitsTarget is returned for compact bits whose target no Z-bit reaches: zero, negative or overflowing, or above
// T(1z00) = 2^255.
var ErrBitsTarget = errors.New("snp07: bits encode no target a Z-bit's target can reach")

var maxZBit = snp01.ZBit{Z: 255, CC: 99}

// MaxZBitForBits returns the largest Z-bit whose target is at least the parent target of compact bits: mining at it or
// below, every block is also a share. SNP-07 §Blocks lets a client that chooses its own Z-bit lower it so; on
// regtest (bits 0x207fffff) it is 1z00. A job whose Z-bit is fixed — an ask's or an order's z — is not clamped:
// every header that clears bits is still a block, share or not, and is submitted.
func MaxZBitForBits(bits uint32) (snp01.ZBit, error) {
	t := snp02.CompactTarget(bits)
	if t.Sign() <= 0 {
		return snp01.ZBit{}, ErrBitsTarget
	}
	return maxZBitFor(t)
}

// maxZBitFor returns the largest z, cc with T(z, cc) ≥ t > 0: T(z, 0) = 2^(256−z), so z = 256 − bitlen(t), plus one
// when t is a power of two, then the largest cc.
func maxZBitFor(t *big.Int) (snp01.ZBit, error) {
	z := 256 - t.BitLen()
	if t.TrailingZeroBits() == uint(t.BitLen()-1) { // a power of two
		z++
	}
	switch {
	case z < 1:
		return snp01.ZBit{}, ErrBitsTarget
	case z > 255:
		return maxZBit, nil
	}
	zb := snp01.ZBit{Z: uint8(z)}
	for cc := 99; cc > 0; cc-- {
		zb.CC = uint8(cc)
		if zb.Target().Cmp(t) >= 0 {
			return zb, nil
		}
	}
	zb.CC = 0
	return zb, nil
}

// ClampZBit returns z when its target is at least the parent target of bits, else MaxZBitForBits(bits): the Z-bit
// to mine at for a Z-bit the client chooses itself (never an ask's or order's z). On regtest every wanted Z-bit above
// 1z00 clamps to 1z00; on mainnet-like bits the wanted Z-bit is far below the parent's and is kept.
func ClampZBit(z snp01.ZBit, bits uint32) (snp01.ZBit, error) {
	if !z.Valid() {
		return snp01.ZBit{}, snp01.ErrZBitRange
	}
	m, err := MaxZBitForBits(bits)
	if err != nil {
		return snp01.ZBit{}, err
	}
	if z.Cmp(m) > 0 {
		return m, nil
	}
	return z, nil
}

// ShareTarget returns a job's share target (SNP-07 §Blocks): the easier — the larger — of T(z) and the parent
// target of compact bits. A client tests every header against both, and keeps every header at or below the share
// target: a share, a block or both (ClassifyHeader). ErrBitsTarget is returned for bits that encode no target.
func ShareTarget(z snp01.ZBit, bits uint32) (*big.Int, error) {
	if !z.Valid() {
		return nil, snp01.ErrZBitRange
	}
	parent := snp02.CompactTarget(bits)
	if parent.Sign() <= 0 {
		return nil, ErrBitsTarget
	}
	if t := z.Target(); t.Cmp(parent) > 0 {
		return t, nil
	}
	return parent, nil
}

// ShareTarget is the job's share target: ShareTarget of its record's Z-bit and its template's bits.
func (j *Job) ShareTarget() (*big.Int, error) { return ShareTarget(j.Record.ZBit, j.Template.Bits) }

// HeaderOutcome is what one header of a job is (SNP-07 §Blocks): a share when its proof of work H is at most T(z),
// a block when H is at most the parent target of bits, each independently.
type HeaderOutcome struct {
	Share bool
	Block bool
}

// Submit reports whether the client MUST submit the header to the NSP: every header that clears bits, whatever the
// job's Z-bit — a block that is no share included.
func (h HeaderOutcome) Submit() bool { return h.Block }

// ClassifyHeader tests a header's proof of work h (big-endian) of a job of Z-bit z under compact bits against both
// targets (SNP-07 §Blocks). ErrBitsTarget is returned for bits that encode no target.
func ClassifyHeader(h *[32]byte, z snp01.ZBit, bits uint32) (HeaderOutcome, error) {
	if !z.Valid() {
		return HeaderOutcome{}, snp01.ErrZBitRange
	}
	if snp02.CompactTarget(bits).Sign() <= 0 {
		return HeaderOutcome{}, ErrBitsTarget
	}
	return HeaderOutcome{Share: snp01.WorkMeets(h, z), Block: snp02.IsBlock(*h, bits)}, nil
}
