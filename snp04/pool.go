package snp04

import (
	"bytes"
	"math/big"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
)

// looksLikePoolUsername reports an <identity> a pool miner would type (SNP-04 §Username, pool-username): a
// <user>.<worker> — any "." in what would be a rig name —, or a coin address of any chain: base58check decoding to 25
// bytes (a version byte, 20 bytes and a valid 4-byte checksum), or bech32 / bech32m with a valid checksum (BIP173,
// BIP350; any human-readable part). The checksums make a rig name that matches by chance practically impossible.
func looksLikePoolUsername(s string) bool {
	return strings.Contains(s, ".") || isBase58Address(s) || isBech32(s)
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// isBase58Address: 25 to 35 base58 characters decoding to exactly 25 bytes whose last 4 are the first 4 of the
// SHA-256d of the first 21.
func isBase58Address(s string) bool {
	if len(s) < 25 || len(s) > 35 {
		return false
	}
	n, radix := new(big.Int), big.NewInt(58)
	for i := 0; i < len(s); i++ {
		d := strings.IndexByte(base58Alphabet, s[i])
		if d < 0 {
			return false
		}
		n.Mul(n, radix).Add(n, big.NewInt(int64(d)))
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	b := append(make([]byte, zeros), n.Bytes()...)
	if len(b) != 25 {
		return false
	}
	var sum [32]byte
	pow.Sha256d(&sum, b[:21])
	return bytes.Equal(sum[:4], b[21:])
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// isBech32: at most 90 characters, not mixed case, a human-readable part of 1 or more characters 33–126 before the
// last "1", at least 6 data characters of the bech32 alphabet after it, and a bech32 or bech32m checksum.
func isBech32(s string) bool {
	if len(s) > 90 {
		return false
	}
	// ASCII only, before any case mapping: strings.ToLower maps U+212A KELVIN SIGN to "k" (P3R4-UX-L02).
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return false
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || len(s)-pos-1 < 6 {
		return false
	}
	values := make([]byte, 0, 2*pos+1+len(s)-pos-1)
	for i := 0; i < pos; i++ {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
		values = append(values, s[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < pos; i++ {
		values = append(values, s[i]&31)
	}
	for i := pos + 1; i < len(s); i++ {
		d := strings.IndexByte(bech32Charset, s[i])
		if d < 0 {
			return false
		}
		values = append(values, byte(d))
	}
	chk := bech32Polymod(values)
	return chk == 1 || chk == 0x2bc830a3
}

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if top>>uint(i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}
