package snp02

import (
	"encoding/binary"
	"math/big"
)

// HeaderSize is the size of a parent block header.
const HeaderSize = 80

// Header is a parent block header: version (4), previous block id (32), merkle root (32), time (4), bits (4) and
// nonce (4) bytes, integers little-endian, hashes in raw byte order.
type Header [HeaderSize]byte

// NewHeader assembles a parent header from its fields.
func NewHeader(version int32, prevBlock, merkleRoot [32]byte, time, bits, nonce uint32) Header {
	var h Header
	binary.LittleEndian.PutUint32(h[0:], uint32(version))
	copy(h[4:36], prevBlock[:])
	copy(h[36:68], merkleRoot[:])
	binary.LittleEndian.PutUint32(h[68:], time)
	binary.LittleEndian.PutUint32(h[72:], bits)
	binary.LittleEndian.PutUint32(h[76:], nonce)
	return h
}

// Version returns the header's version field.
func (h *Header) Version() int32 { return int32(binary.LittleEndian.Uint32(h[0:])) }

// PrevBlock returns the previous block id, raw byte order.
func (h *Header) PrevBlock() (p [32]byte) { copy(p[:], h[4:36]); return }

// MerkleRoot returns the merkle root, raw byte order.
func (h *Header) MerkleRoot() (m [32]byte) { copy(m[:], h[36:68]); return }

// Time returns the header's time.
func (h *Header) Time() uint32 { return binary.LittleEndian.Uint32(h[68:]) }

// Bits returns the compact parent target.
func (h *Header) Bits() uint32 { return binary.LittleEndian.Uint32(h[72:]) }

// Nonce returns the header nonce.
func (h *Header) Nonce() uint32 { return binary.LittleEndian.Uint32(h[76:]) }

// SetNonce sets the header nonce.
func (h *Header) SetNonce(n uint32) { binary.LittleEndian.PutUint32(h[76:], n) }

// SetVersion sets the version field (for version rolling).
func (h *Header) SetVersion(v int32) { binary.LittleEndian.PutUint32(h[0:], uint32(v)) }

// CompactTarget expands a compact `bits` value into the parent chain's target; a negative or overflowing encoding
// gives 0, which no hash clears.
func CompactTarget(bits uint32) *big.Int {
	exp := bits >> 24
	mant := int64(bits & 0x007fffff)
	if bits&0x00800000 != 0 {
		return new(big.Int)
	}
	t := big.NewInt(mant)
	if exp <= 3 {
		return t.Rsh(t, uint(8*(3-exp)))
	}
	t.Lsh(t, uint(8*(exp-3)))
	if t.BitLen() > 256 {
		return new(big.Int)
	}
	return t
}

// IsBlock reports whether a proof hash H (big-endian, as a merged note's H) clears the parent target of bits.
func IsBlock(h [32]byte, bits uint32) bool {
	t := CompactTarget(bits)
	return t.Sign() > 0 && new(big.Int).SetBytes(h[:]).Cmp(t) <= 0
}
