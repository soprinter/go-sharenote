package snp05

import (
	"encoding/hex"
	"math/big"

	"github.com/soprinter/go-sharenote/v2/internal/bech32"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// MaxBolt11 is the most characters of a bolt11 a reader reads (SNP-05 §Settling, Reading the bolt11).
const MaxBolt11 = 7089

// MaxZapMsat is the largest invoice amount a reader reads: ⌊(2^63 − 1) / 10⌋ msat, so the digits of a pico amount
// (10 per msat) always fit a signed 64-bit integer.
const MaxZapMsat = 922337203685477580

var maxZapMsat = big.NewInt(MaxZapMsat)

// MaxBolt11Digits is the most digits of a bolt11 amount (SNP-05, P3F11-1): any longer amount without leading zeros
// is past MaxZapMsat under every multiplier.
const MaxBolt11Digits = 19

// The bolt11 grammar's fixed widths, in 5-bit words (characters).
const (
	bolt11Timestamp = 7   // the timestamp
	bolt11Signature = 104 // the signature
	bolt11Hash      = 52  // a p field: 256 bits and 4 zero bits
	bolt11FieldP    = 1   // the type of a p field ("p" is word 1)
)

// Bolt11 is what a reader takes from a zap receipt's bolt11 (SNP-05 §Settling, P3F10-2): its amount in msat (nil
// for an invoice without one) and its one payment hash (64 lowercase hex). Nothing else of the invoice is read.
type Bolt11 struct {
	AmountMsat  *big.Int
	PaymentHash string
}

// ReadBolt11 reads a bolt11 by SNP-05's grammar (§Settling, Reading the bolt11; P3F10-2), and nothing more: at most
// MaxBolt11 characters of lowercase bech32 — a bech32 checksum, never bech32m — split at the last "1"; the
// human-readable part "ln", a currency of one or more a–z, then nothing or an amount of 1 to 19 digits without
// leading zeros, with an optional multiplier m, u, n or p (× 10^11, 10^8, 10^5, 10^2 msat, or ÷ 10 for p, whose digits end in 0), at most
// MaxZapMsat msat; the data part a 7-character timestamp, tagged fields — each a type character, 2 length characters
// (big-endian) and that many data characters — ending exactly 104 characters (the signature) before the checksum;
// exactly one field of type p, of 52 characters whose last 4 bits are 0: its first 256 bits are the payment hash.
// The signature and every other field (d, h, x, n, 9 …) are not read. ok is false for anything else.
func ReadBolt11(s string) (b Bolt11, ok bool) {
	hrp, words, ok := bech32.Words(s, MaxBolt11)
	if !ok || len(hrp) < 3 || hrp[:2] != "ln" {
		return Bolt11{}, false
	}
	i := 2
	for i < len(hrp) && hrp[i] >= 'a' && hrp[i] <= 'z' {
		i++
	}
	if i == 2 {
		return Bolt11{}, false
	}
	if i < len(hrp) {
		if b.AmountMsat, ok = bolt11Amount(hrp[i:]); !ok {
			return Bolt11{}, false
		}
	}
	if len(words) < bolt11Timestamp+bolt11Signature {
		return Bolt11{}, false
	}
	fields := words[bolt11Timestamp : len(words)-bolt11Signature]
	var p []byte
	for k := 0; k < len(fields); {
		if k+3 > len(fields) {
			return Bolt11{}, false
		}
		typ, n := fields[k], int(fields[k+1])<<5|int(fields[k+2])
		k += 3
		if k+n > len(fields) {
			return Bolt11{}, false
		}
		if typ == bolt11FieldP {
			if p != nil || n != bolt11Hash {
				return Bolt11{}, false
			}
			p = fields[k : k+n]
		}
		k += n
	}
	if p == nil || p[bolt11Hash-1]&0x0f != 0 {
		return Bolt11{}, false
	}
	var h [32]byte
	acc, bits, j := 0, 0, 0
	for _, w := range p {
		acc = acc<<5 | int(w)
		bits += 5
		if bits >= 8 && j < len(h) {
			bits -= 8
			h[j] = byte(acc >> bits)
			acc &= 1<<bits - 1
			j++
		}
	}
	b.PaymentHash = hex.EncodeToString(h[:])
	return b, true
}

// bolt11Amount reads the amount of a human-readable part after its currency: digits, then optionally m, u, n or p.
func bolt11Amount(a string) (*big.Int, bool) {
	digits, mult := a, byte(0)
	if c := a[len(a)-1]; c < '0' || c > '9' {
		digits, mult = a[:len(a)-1], c
	}
	// No leading zeros and at most MaxBolt11Digits digits, by length before converting (P3F11-1).
	v, ok := evt.ParseBig(digits, MaxBolt11Digits)
	if !ok {
		return nil, false
	}
	switch mult {
	case 0:
		v.Mul(v, big.NewInt(100_000_000_000))
	case 'm':
		v.Mul(v, big.NewInt(100_000_000))
	case 'u':
		v.Mul(v, big.NewInt(100_000))
	case 'n':
		v.Mul(v, big.NewInt(100))
	case 'p':
		if digits[len(digits)-1] != '0' {
			return nil, false
		}
		v.Quo(v, big.NewInt(10))
	default:
		return nil, false
	}
	if v.Cmp(maxZapMsat) > 0 {
		return nil, false
	}
	return v, true
}
