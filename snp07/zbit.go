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
