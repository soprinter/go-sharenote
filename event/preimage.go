package event

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// snotMagic domain-separates a Sharenote preimage from a bare block header or
// arbitrary data hashed under the same function (NIP-SN §Preimage Serialization).
var snotMagic = []byte("SNOT") // 53 4E 4F 54

// PreimageVersion is the only §Preimage Serialization layout this SDK encodes
// (version 1). An unknown version on the wire ⇒ SKIP (A1), never reject-as-fraud.
const PreimageVersion = 1

// Preimage is the decoded NIP-SN §Preimage Serialization record — the
// fixed-schema, length-prefixed binary artifact a generic Sharenote commits and
// hashes. The event's content is its lowercase hex.
type Preimage struct {
	// Version is the committed schema version (1).
	Version uint8
	// Algorithm is the lowercase registry id (the note's "currency").
	Algorithm string
	// Identity is the minter's 32-byte BIP-340 x-only pubkey; it MUST equal the
	// event pubkey (the signer) for an ATTRIBUTED verdict.
	Identity []byte
	// Target is the declared 256-bit difficulty floor T, 32 bytes big-endian.
	Target []byte
	// Binding is the OPTIONAL opaque anti-replay slot: empty ⇒ free/reusable,
	// set ⇒ app-scoped. The protocol never interprets it.
	Binding []byte
	// Nonce is the search field (length ≥ 1).
	Nonce []byte
}

// Serialize encodes the preimage into its canonical §Preimage Serialization
// bytes: MAGIC, version, u16-length-prefixed lowercase algorithm, 32-byte
// identity, 32-byte target, u16-length-prefixed binding, u16-length-prefixed
// nonce. The algorithm MUST already be lowercase-canonical and identity/target
// MUST be exactly 32 bytes; a non-empty nonce is required.
func (p Preimage) Serialize() ([]byte, error) {
	if p.Version != PreimageVersion {
		return nil, fmt.Errorf("event: unsupported preimage version %d", p.Version)
	}
	if p.Algorithm == "" || p.Algorithm != strings.ToLower(p.Algorithm) {
		return nil, fmt.Errorf("event: algorithm %q must be non-empty lowercase", p.Algorithm)
	}
	if len(p.Identity) != 32 {
		return nil, fmt.Errorf("event: identity must be 32 bytes, got %d", len(p.Identity))
	}
	if len(p.Target) != 32 {
		return nil, fmt.Errorf("event: target must be 32 bytes, got %d", len(p.Target))
	}
	if len(p.Nonce) < 1 {
		return nil, errors.New("event: nonce must be at least one byte")
	}
	if len(p.Algorithm) > 0xffff || len(p.Binding) > 0xffff || len(p.Nonce) > 0xffff {
		return nil, errors.New("event: a variable-length field exceeds 65535 bytes")
	}
	var b bytes.Buffer
	b.Write(snotMagic)
	b.WriteByte(p.Version)
	writeU16Prefixed(&b, []byte(p.Algorithm))
	b.Write(p.Identity)
	b.Write(p.Target)
	writeU16Prefixed(&b, p.Binding)
	writeU16Prefixed(&b, p.Nonce)
	return b.Bytes(), nil
}

func writeU16Prefixed(b *bytes.Buffer, data []byte) {
	var lp [2]byte
	binary.BigEndian.PutUint16(lp[:], uint16(len(data)))
	b.Write(lp[:])
	b.Write(data)
}

// ParsePreimage decodes canonical §Preimage Serialization bytes. It enforces the
// anti-ambiguity property: exactly one preimage maps to one record, so **any
// trailing bytes** after the nonce, a bad MAGIC, or a truncated field is a
// non-canonical REJECT (NIP-SN §Preimage Serialization). It does not look up the
// algorithm; an unknown version is returned as a typed error the caller SKIPs.
func ParsePreimage(data []byte) (Preimage, error) {
	var p Preimage
	if len(data) < 5 || !bytes.Equal(data[:4], snotMagic) {
		return p, errors.New("event: preimage missing SNOT magic")
	}
	p.Version = data[4]
	if p.Version != PreimageVersion {
		return p, &SkipError{reason: fmt.Sprintf("unknown preimage version %d", p.Version)}
	}
	o := 5
	alg, o, err := readU16Prefixed(data, o, "algorithm")
	if err != nil {
		return p, err
	}
	p.Algorithm = string(alg)
	if p.Algorithm != strings.ToLower(p.Algorithm) {
		return p, fmt.Errorf("event: committed algorithm %q is not lowercase-canonical", p.Algorithm)
	}
	if o+64 > len(data) {
		return p, errors.New("event: preimage truncated before identity/target")
	}
	p.Identity = append([]byte(nil), data[o:o+32]...)
	o += 32
	p.Target = append([]byte(nil), data[o:o+32]...)
	o += 32
	binding, o, err := readU16Prefixed(data, o, "binding")
	if err != nil {
		return p, err
	}
	p.Binding = binding
	nonce, o, err := readU16Prefixed(data, o, "nonce")
	if err != nil {
		return p, err
	}
	if len(nonce) < 1 {
		return p, errors.New("event: preimage nonce must be at least one byte")
	}
	p.Nonce = nonce
	if o != len(data) {
		return p, errors.New("event: non-canonical preimage: trailing bytes after nonce")
	}
	return p, nil
}

func readU16Prefixed(data []byte, o int, field string) ([]byte, int, error) {
	if o+2 > len(data) {
		return nil, o, fmt.Errorf("event: preimage truncated reading %s length", field)
	}
	n := int(binary.BigEndian.Uint16(data[o : o+2]))
	o += 2
	if o+n > len(data) {
		return nil, o, fmt.Errorf("event: preimage truncated reading %s", field)
	}
	out := append([]byte(nil), data[o:o+n]...)
	return out, o + n, nil
}

// SkipError marks a condition a verifier MUST treat as SKIP (cannot evaluate),
// never reject-as-fraud: an unknown preimage version or an unregistered
// algorithm (NIP-SN A1).
type SkipError struct{ reason string }

func (e *SkipError) Error() string { return "event: SKIP: " + e.reason }

// IsSkip reports whether err is a SKIP condition (unknown version/algorithm).
func IsSkip(err error) bool {
	var se *SkipError
	return errors.As(err, &se)
}
