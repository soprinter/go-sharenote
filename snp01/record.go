package snp01

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Tag is the 4-byte record tag `SN4U`.
var Tag = [4]byte{'S', 'N', '4', 'U'}

// Version is the record version this package reads and writes.
const Version = 1

// MaxField is the largest algorithm, binding or nonce: its length is a u16.
const MaxField = 0xFFFF

// Record is an SN4U record (SNP-01 §The record). Records returned by ParseRecord alias the parsed bytes in Binding
// and Nonce.
type Record struct {
	Algorithm string
	Identity  [32]byte
	ZBit      ZBit
	Binding   []byte
	Nonce     []byte
}

// ErrEncode is wrapped by every error of Record.AppendBinary.
var ErrEncode = errors.New("snp01: record cannot be encoded canonically")

// Len returns the encoded length of the record.
func (r *Record) Len() int {
	return 4 + 1 + 2 + len(r.Algorithm) + 32 + 2 + 2 + len(r.Binding) + 2 + len(r.Nonce)
}

// AppendBinary appends the canonical encoding of r to dst. It refuses anything a verifier would REJECT for form
// (checks 3 and 4): an algorithm not lowercase ASCII, an invalid identity, an invalid Z-bit or a field over 65,535
// bytes. The algorithm need not be registered.
func (r *Record) AppendBinary(dst []byte) ([]byte, error) { return r.appendBinary(dst, nil) }

// appendBinary is AppendBinary; an identity equal to known (when not nil) is not validated again.
func (r *Record) appendBinary(dst []byte, known *[32]byte) ([]byte, error) {
	switch {
	case !ValidAlgorithmID(r.Algorithm):
		return dst, fmt.Errorf("%w: algorithm %q is not lowercase ASCII", ErrEncode, r.Algorithm)
	case len(r.Algorithm) > MaxField || len(r.Binding) > MaxField || len(r.Nonce) > MaxField:
		return dst, fmt.Errorf("%w: a field exceeds 65535 bytes", ErrEncode)
	case (known == nil || r.Identity != *known) && !ValidIdentity(r.Identity[:]):
		return dst, fmt.Errorf("%w: identity is not a BIP-340 x-only key", ErrEncode)
	case !r.ZBit.Valid():
		return dst, fmt.Errorf("%w: %v", ErrEncode, ErrZBitRange)
	}
	return r.appendUnchecked(dst, r.Nonce), nil
}

// appendUnchecked writes the layout with the given nonce, without validation.
func (r *Record) appendUnchecked(dst, nonce []byte) []byte {
	dst = append(dst, Tag[:]...)
	dst = append(dst, Version)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(r.Algorithm)))
	dst = append(dst, r.Algorithm...)
	dst = append(dst, r.Identity[:]...)
	dst = append(dst, r.ZBit.Z, r.ZBit.CC)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(r.Binding)))
	dst = append(dst, r.Binding...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(nonce)))
	return append(dst, nonce...)
}

// MarshalBinary returns the canonical encoding of r.
func (r *Record) MarshalBinary() ([]byte, error) { return r.AppendBinary(make([]byte, 0, r.Len())) }

// ValidIdentity reports whether b is a valid BIP-340 x-only public key: 32 bytes, x below the field prime, and
// x³ + 7 a square. It does not allocate.
func ValidIdentity(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var x, y secp256k1.FieldVal
	if overflow := x.SetByteSlice(b); overflow {
		return false
	}
	return secp256k1.DecompressY(&x, false, &y)
}

// ParseRecord runs record checks 1–4 (SNP-01 §Verification) and returns the fields. The first failing check decides:
// the error is one of the *Error values of this package, whose Verdict is REJECT or SKIP. The returned Binding and
// Nonce alias b; Algorithm is the registry's own string. It does not allocate.
func ParseRecord(b []byte) (Record, error) {
	var r Record
	_, err := parseRecord(&r, b, nil)
	return r, err
}

// parseRecord is ParseRecord returning the registry entry as well. An identity equal to known (when not nil), a key
// already validated, is not validated again.
func parseRecord(r *Record, b []byte, known *[32]byte) (Algorithm, error) {
	if len(b) < 5 || [4]byte(b[:4]) != Tag { // check 1: the tag and a version byte
		return nil, ErrTag
	}
	if b[4] != Version {
		return nil, ErrVersion
	}
	p := parser{b: b, i: 5}
	id, ok := p.field()
	if !ok {
		return nil, ErrTruncated
	}
	for _, c := range id {
		if !lowerASCII(c) {
			return nil, ErrAlgorithmCase
		}
	}
	alg, ok := lookupBytes(id)
	if !ok {
		return nil, ErrAlgorithmUnknown
	}
	if len(b)-p.i < 34 {
		return nil, ErrTruncated
	}
	copy(r.Identity[:], b[p.i:p.i+32])
	r.ZBit = ZBit{Z: b[p.i+32], CC: b[p.i+33]}
	p.i += 34
	if r.Binding, ok = p.field(); !ok {
		return nil, ErrTruncated
	}
	if r.Nonce, ok = p.field(); !ok {
		return nil, ErrTruncated
	}
	switch {
	case p.i != len(b):
		return nil, ErrTrailing
	case (known == nil || r.Identity != *known) && !ValidIdentity(r.Identity[:]):
		return nil, ErrIdentity
	case r.ZBit.Z < 1:
		return nil, ErrZeroZ
	case r.ZBit.CC > 99:
		return nil, ErrCentiBits
	}
	r.Algorithm = alg.ID()
	return alg, nil
}

type parser struct {
	b []byte
	i int
}

// field reads a u16 length and that many bytes.
func (p *parser) field() ([]byte, bool) {
	if len(p.b)-p.i < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(p.b[p.i:]))
	p.i += 2
	if len(p.b)-p.i < n {
		return nil, false
	}
	v := p.b[p.i : p.i+n : p.i+n]
	p.i += n
	return v, true
}
