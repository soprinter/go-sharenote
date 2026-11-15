package snp06

import (
	"math/big"
	"strings"
)

// DefaultInvoiceExpiry is a BOLT11 invoice's expiry, in seconds after its timestamp, without an `x` field.
const DefaultInvoiceExpiry = 3600

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// signatureWords is the length of a BOLT11 signature in 5-bit words (65 bytes).
const signatureWords = 104

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if top>>i&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// InvoiceExpiry returns a BOLT11 invoice's own expiry, Unix seconds (SNP-06 §Paying): its timestamp plus its first
// `x` field, DefaultInvoiceExpiry without one. ok is false when the invoice is not in form: not all lower or all upper
// case, no separator, a character outside bech32, a failing bech32 checksum, a data part shorter than the timestamp
// and signature, or a tagged field overrunning the signature. Neither the amount nor the signature is checked here.
func InvoiceExpiry(invoice string) (expiry *big.Int, ok bool) {
	s := invoice
	if strings.ToUpper(s) == s {
		s = strings.ToLower(s)
	}
	if strings.ToLower(s) != s {
		return nil, false
	}
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 {
		return nil, false
	}
	hrp, data := s[:sep], s[sep+1:]
	words := make([]byte, len(data))
	for i := 0; i < len(data); i++ {
		w := strings.IndexByte(bech32Charset, data[i])
		if w < 0 {
			return nil, false
		}
		words[i] = byte(w)
	}
	if len(words) < 7+signatureWords+6 {
		return nil, false
	}
	exp := make([]byte, 0, 2*len(hrp)+1+len(words))
	for i := 0; i < len(hrp); i++ {
		exp = append(exp, hrp[i]>>5)
	}
	exp = append(exp, 0)
	for i := 0; i < len(hrp); i++ {
		exp = append(exp, hrp[i]&31)
	}
	if bech32Polymod(append(exp, words...)) != 1 {
		return nil, false
	}
	words = words[:len(words)-6]
	value := func(ws []byte) *big.Int {
		v := new(big.Int)
		for _, w := range ws {
			v.Lsh(v, 5).Or(v, big.NewInt(int64(w)))
		}
		return v
	}
	ts := value(words[:7])
	end := len(words) - signatureWords
	var x *big.Int
	for i := 7; i < end; {
		if i+3 > end {
			return nil, false
		}
		typ, n := words[i], int(words[i+1])*32+int(words[i+2])
		if i+3+n > end {
			return nil, false
		}
		if typ == 6 && x == nil { // x: expiry seconds; the first one counts
			x = value(words[i+3 : i+3+n])
		}
		i += 3 + n
	}
	if x == nil {
		x = big.NewInt(DefaultInvoiceExpiry)
	}
	return ts.Add(ts, x), true
}

// InvoiceWithin reports whether a BOLT11 invoice is in form (InvoiceExpiry) and expires at most at expiration, as a
// quote's invoice must (SNP-06 §Paying, step 1).
func InvoiceWithin(invoice string, expiration int64) bool {
	e, ok := InvoiceExpiry(invoice)
	return ok && e.Cmp(big.NewInt(expiration)) <= 0
}
