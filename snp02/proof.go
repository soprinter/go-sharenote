package snp02

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// MaxProof is the largest proof: the record's nonce has a u16 length.
const MaxProof = 0xFFFF

// Proof is what a merged note's nonce holds (SNP-02 §Proof). Proofs returned by UnpackProof alias the nonce.
type Proof struct {
	Header         Header
	Coinbase       []byte
	CoinbaseBranch Branch
	AuxBranch      Branch
	AuxMask        uint32
}

// Proof layout errors.
var (
	ErrProofTruncated = errors.New("snp02: proof ends early")
	ErrProofTrailing  = errors.New("snp02: bytes left over after the side mask")
	ErrBranchLength   = errors.New("snp02: a branch holds more than 30 hashes")
	ErrProofSize      = errors.New("snp02: proof or coinbase larger than 65535 bytes")
)

// Len returns the packed length.
func (p *Proof) Len() int {
	return HeaderSize + 2 + len(p.Coinbase) + 1 + len(p.CoinbaseBranch) + 1 + len(p.AuxBranch) + 4
}

// AppendBinary appends the packed proof: header, coinbase length (u16 BE), coinbase, coinbase branch count and
// hashes, aux branch count and hashes, side mask (u32 BE).
func (p *Proof) AppendBinary(dst []byte) ([]byte, error) {
	switch {
	case len(p.CoinbaseBranch)%32 != 0 || len(p.AuxBranch)%32 != 0:
		return dst, fmt.Errorf("snp02: a branch is not a whole number of 32-byte hashes")
	case p.CoinbaseBranch.Len() > MaxBranch || p.AuxBranch.Len() > MaxBranch:
		return dst, ErrBranchLength
	case len(p.Coinbase) > MaxProof || p.Len() > MaxProof:
		return dst, ErrProofSize
	}
	dst = append(dst, p.Header[:]...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(p.Coinbase)))
	dst = append(dst, p.Coinbase...)
	dst = append(dst, byte(p.CoinbaseBranch.Len()))
	dst = append(dst, p.CoinbaseBranch...)
	dst = append(dst, byte(p.AuxBranch.Len()))
	dst = append(dst, p.AuxBranch...)
	return binary.BigEndian.AppendUint32(dst, p.AuxMask), nil
}

// MarshalBinary returns the packed proof.
func (p *Proof) MarshalBinary() ([]byte, error) { return p.AppendBinary(make([]byte, 0, p.Len())) }

// UnpackProof reads a proof from a merged note's nonce: each branch at most 30 hashes, nothing left over. It does not
// parse the coinbase (see ParseCoinbase) and does not allocate.
func UnpackProof(n []byte) (Proof, error) {
	var p Proof
	return p, unpackProof(&p, n)
}

func unpackProof(p *Proof, n []byte) error {
	if len(n) < HeaderSize+2 {
		return ErrProofTruncated
	}
	copy(p.Header[:], n)
	i := HeaderSize
	l := int(binary.BigEndian.Uint16(n[i:]))
	i += 2
	if len(n)-i < l {
		return ErrProofTruncated
	}
	p.Coinbase = n[i : i+l : i+l]
	i += l
	var err error
	if p.CoinbaseBranch, i, err = branchAt(n, i); err != nil {
		return err
	}
	if p.AuxBranch, i, err = branchAt(n, i); err != nil {
		return err
	}
	if len(n)-i < 4 {
		return ErrProofTruncated
	}
	p.AuxMask = binary.BigEndian.Uint32(n[i:])
	if i+4 != len(n) {
		return ErrProofTrailing
	}
	return nil
}

func branchAt(n []byte, i int) (Branch, int, error) {
	if len(n)-i < 1 {
		return nil, i, ErrProofTruncated
	}
	k := int(n[i])
	i++
	if k > MaxBranch {
		return nil, i, ErrBranchLength
	}
	if len(n)-i < 32*k {
		return nil, i, ErrProofTruncated
	}
	return Branch(n[i : i+32*k : i+32*k]), i + 32*k, nil
}
