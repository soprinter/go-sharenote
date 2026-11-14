// Package pow holds the proof-of-work hash functions of the Sharenote algorithm registry, written so that verifying
// a share allocates nothing on the hot path: SHA-256d over a byte slice, and scrypt with N = 1024, r = 1, p = 1 and a
// 32-byte output, its 128 KiB scratchpad reused through a pool.
package pow

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math/bits"
	"sync"
)

// Sha256d writes SHA-256(SHA-256(data)) to dst.
func Sha256d(dst *[32]byte, data []byte) {
	first := sha256.Sum256(data)
	*dst = sha256.Sum256(first[:])
}

const (
	scryptN     = 1024
	blockWords  = 32  // 128·r bytes as little-endian uint32 words, r = 1
	blockBytes  = 128 // 128·r·p bytes, r = p = 1
	hmacBlock   = 64
	sha256Bytes = 32
)

// scryptState is the reusable working memory of one scrypt evaluation.
type scryptState struct {
	v     [scryptN][blockWords]uint32
	x     [blockWords]uint32
	b     [blockBytes]byte
	inner hash.Hash
	outer hash.Hash
	key   [hmacBlock]byte
	pad   [hmacBlock]byte
	sum   [sha256Bytes]byte
	ctr   [4]byte
}

var scryptPool = sync.Pool{New: func() any {
	return &scryptState{inner: sha256.New(), outer: sha256.New()}
}}

// Scrypt writes scrypt(data, salt = data, N = 1024, r = 1, p = 1, 32 bytes) to dst — the SNP-01 `scrypt` function and
// the SNP-02 `scrypt-aux` parent proof of work (Litecoin's).
func Scrypt(dst *[32]byte, data []byte) {
	s := scryptPool.Get().(*scryptState)
	s.setKey(data)
	// B = PBKDF2-HMAC-SHA256(P, S = P, c = 1, 128 bytes): four HMAC blocks.
	for i := uint32(1); i <= blockBytes/sha256Bytes; i++ {
		s.hmac(data, i)
		copy(s.b[(i-1)*sha256Bytes:], s.sum[:])
	}
	for i := range s.x {
		s.x[i] = binary.LittleEndian.Uint32(s.b[4*i:])
	}
	s.romix()
	for i, w := range s.x {
		binary.LittleEndian.PutUint32(s.b[4*i:], w)
	}
	// DK = PBKDF2-HMAC-SHA256(P, S = B', c = 1, 32 bytes): one HMAC block.
	s.hmac(s.b[:], 1)
	*dst = s.sum
	scryptPool.Put(s)
}

// setKey prepares the HMAC key: the password itself, or its SHA-256 when longer than a block, zero-padded.
func (s *scryptState) setKey(password []byte) {
	s.key = [hmacBlock]byte{}
	if len(password) > hmacBlock {
		s.inner.Reset()
		s.inner.Write(password)
		s.inner.Sum(s.key[:0])
		return
	}
	copy(s.key[:], password)
}

// hmac sets s.sum to HMAC-SHA256(key, msg ‖ INT_32_BE(i)).
func (s *scryptState) hmac(msg []byte, i uint32) {
	for j := range s.pad {
		s.pad[j] = s.key[j] ^ 0x36
	}
	binary.BigEndian.PutUint32(s.ctr[:], i)
	s.inner.Reset()
	s.inner.Write(s.pad[:])
	s.inner.Write(msg)
	s.inner.Write(s.ctr[:])
	s.inner.Sum(s.sum[:0])
	for j := range s.pad {
		s.pad[j] = s.key[j] ^ 0x5c
	}
	s.outer.Reset()
	s.outer.Write(s.pad[:])
	s.outer.Write(s.sum[:])
	s.outer.Sum(s.sum[:0])
}

// romix is scrypt's ROMix for r = 1 over s.x.
func (s *scryptState) romix() {
	for i := range s.v {
		s.v[i] = s.x
		blockMix(&s.x)
	}
	for range scryptN {
		j := s.x[16] & (scryptN - 1) // Integerify: the first word of the last 64-byte block
		for k := range s.x {
			s.x[k] ^= s.v[j][k]
		}
		blockMix(&s.x)
	}
}

// blockMix is scrypt's BlockMix with Salsa20/8 for r = 1: Y0 = H(B1 ⊕ B0), Y1 = H(Y0 ⊕ B1), output Y0 ‖ Y1.
func blockMix(b *[blockWords]uint32) {
	var x [16]uint32
	copy(x[:], b[16:])
	for i := range 16 {
		x[i] ^= b[i]
	}
	salsa208(&x)
	var y0 [16]uint32
	y0 = x
	for i := range 16 {
		x[i] ^= b[16+i]
	}
	salsa208(&x)
	copy(b[:16], y0[:])
	copy(b[16:], x[:])
}

// salsa208 applies the Salsa20/8 core to b in place.
func salsa208(b *[16]uint32) {
	x0, x1, x2, x3, x4, x5, x6, x7 := b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
	x8, x9, x10, x11, x12, x13, x14, x15 := b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
	for range 4 { // 8 rounds, two per iteration
		x4 ^= bits.RotateLeft32(x0+x12, 7)
		x8 ^= bits.RotateLeft32(x4+x0, 9)
		x12 ^= bits.RotateLeft32(x8+x4, 13)
		x0 ^= bits.RotateLeft32(x12+x8, 18)
		x9 ^= bits.RotateLeft32(x5+x1, 7)
		x13 ^= bits.RotateLeft32(x9+x5, 9)
		x1 ^= bits.RotateLeft32(x13+x9, 13)
		x5 ^= bits.RotateLeft32(x1+x13, 18)
		x14 ^= bits.RotateLeft32(x10+x6, 7)
		x2 ^= bits.RotateLeft32(x14+x10, 9)
		x6 ^= bits.RotateLeft32(x2+x14, 13)
		x10 ^= bits.RotateLeft32(x6+x2, 18)
		x3 ^= bits.RotateLeft32(x15+x11, 7)
		x7 ^= bits.RotateLeft32(x3+x15, 9)
		x11 ^= bits.RotateLeft32(x7+x3, 13)
		x15 ^= bits.RotateLeft32(x11+x7, 18)

		x1 ^= bits.RotateLeft32(x0+x3, 7)
		x2 ^= bits.RotateLeft32(x1+x0, 9)
		x3 ^= bits.RotateLeft32(x2+x1, 13)
		x0 ^= bits.RotateLeft32(x3+x2, 18)
		x6 ^= bits.RotateLeft32(x5+x4, 7)
		x7 ^= bits.RotateLeft32(x6+x5, 9)
		x4 ^= bits.RotateLeft32(x7+x6, 13)
		x5 ^= bits.RotateLeft32(x4+x7, 18)
		x11 ^= bits.RotateLeft32(x10+x9, 7)
		x8 ^= bits.RotateLeft32(x11+x10, 9)
		x9 ^= bits.RotateLeft32(x8+x11, 13)
		x10 ^= bits.RotateLeft32(x9+x8, 18)
		x12 ^= bits.RotateLeft32(x15+x14, 7)
		x13 ^= bits.RotateLeft32(x12+x15, 9)
		x14 ^= bits.RotateLeft32(x13+x12, 13)
		x15 ^= bits.RotateLeft32(x14+x13, 18)
	}
	b[0] += x0
	b[1] += x1
	b[2] += x2
	b[3] += x3
	b[4] += x4
	b[5] += x5
	b[6] += x6
	b[7] += x7
	b[8] += x8
	b[9] += x9
	b[10] += x10
	b[11] += x11
	b[12] += x12
	b[13] += x13
	b[14] += x14
	b[15] += x15
}
