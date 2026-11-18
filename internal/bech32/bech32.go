// Package bech32 decodes BIP-173 bech32 strings of any length (LUD-01 LNURLs are longer than BIP-173's 90).
package bech32

import "strings"

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// Decode reads s — ASCII, not mixed case, a human-readable part of 1 or more characters 33–126 before the last "1",
// at least 6 data characters after it and a bech32 (not bech32m) checksum — and returns its lowercase hrp and its data
// converted from 5-bit groups to bytes (the padding at most 4 zero bits). maxLen bounds len(s).
func Decode(s string, maxLen int) (hrp string, data []byte, ok bool) {
	if len(s) > maxLen {
		return "", nil, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return "", nil, false
		}
	}
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", nil, false
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || len(s)-pos-1 < 6 {
		return "", nil, false
	}
	values := make([]byte, 0, 2*pos+1+len(s)-pos-1)
	for i := 0; i < pos; i++ {
		if s[i] < 33 || s[i] > 126 {
			return "", nil, false
		}
		values = append(values, s[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < pos; i++ {
		values = append(values, s[i]&31)
	}
	d := make([]byte, 0, len(s)-pos-1)
	for i := pos + 1; i < len(s); i++ {
		v := strings.IndexByte(charset, s[i])
		if v < 0 {
			return "", nil, false
		}
		d = append(d, byte(v))
	}
	values = append(values, d...)
	if polymod(values) != 1 {
		return "", nil, false
	}
	d = d[:len(d)-6]
	acc, bits := 0, 0
	for _, v := range d {
		acc = acc<<5 | int(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			data = append(data, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	if bits >= 5 || acc != 0 {
		return "", nil, false
	}
	return s[:pos], data, true
}

// Words reads s as lowercase bech32 (BIP-173, not bech32m) of at most maxLen characters: a human-readable part of 1
// or more characters 33–126 other than A–Z before the last "1", at least 6 data characters of the bech32 charset after
// it, a bech32 checksum (constant 1) over both. It returns the hrp and the 5-bit data words without the checksum (no
// regrouping, so any word count reads: a BOLT 11 invoice's data part).
func Words(s string, maxLen int) (hrp string, words []byte, ok bool) {
	if len(s) > maxLen {
		return "", nil, false
	}
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || len(s)-pos-1 < 6 {
		return "", nil, false
	}
	values := make([]byte, 0, 2*pos+len(s))
	for i := 0; i < pos; i++ {
		if s[i] < 33 || s[i] > 126 || s[i] >= 'A' && s[i] <= 'Z' {
			return "", nil, false
		}
		values = append(values, s[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < pos; i++ {
		values = append(values, s[i]&31)
	}
	n := len(values)
	for i := pos + 1; i < len(s); i++ {
		v := strings.IndexByte(charset, s[i])
		if v < 0 {
			return "", nil, false
		}
		values = append(values, byte(v))
	}
	if polymod(values) != 1 {
		return "", nil, false
	}
	return s[:pos], values[n : len(values)-6], true
}

// Checksum is the 6 checksum words of data under hrp: bech32 (constant 1), or bech32m (constant 0x2bc830a3) when m.
func Checksum(hrp string, data []byte, m bool) []byte {
	values := make([]byte, 0, 2*len(hrp)+1+len(data)+6)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]&31)
	}
	values = append(values, data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	c := uint32(1)
	if m {
		c = 0x2bc830a3
	}
	chk := polymod(values) ^ c
	out := make([]byte, 6)
	for i := range out {
		out[i] = byte(chk >> uint(5*(5-i)) & 31)
	}
	return out
}

// Charset is the bech32 data alphabet: word v is Charset[v].
const Charset = charset

func polymod(values []byte) uint32 {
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

// Encode writes data as lowercase bech32 (not bech32m) under hrp, 8-bit bytes regrouped into 5-bit groups with zero
// padding: the inverse of Decode, for building LNURLs.
func Encode(hrp string, data []byte) string {
	var d []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			d = append(d, byte(acc>>bits&31))
		}
		acc &= 1<<bits - 1
	}
	if bits > 0 {
		d = append(d, byte(acc<<(5-bits)&31))
	}
	values := make([]byte, 0, 2*len(hrp)+1+len(d)+6)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]&31)
	}
	values = append(values, d...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	chk := polymod(values) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range d {
		sb.WriteByte(charset[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(charset[chk>>uint(5*(5-i))&31])
	}
	return sb.String()
}
