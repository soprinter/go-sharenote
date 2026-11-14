package snp02

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"sync"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// The SNP-02 registry ids.
const (
	AlgSHA256DAux = "sha256d-aux"
	AlgScryptAux  = "scrypt-aux"
)

// Base returns the parent proof-of-work algorithm of an -aux id ("sha256d" for "sha256d-aux"), and whether id is one
// this package defines.
func Base(id string) (string, bool) {
	switch id {
	case AlgSHA256DAux:
		return snp01.AlgSHA256D, true
	case AlgScryptAux:
		return snp01.AlgScrypt, true
	}
	return "", false
}

// IsAux reports whether id is an algorithm of this package.
func IsAux(id string) bool { _, ok := Base(id); return ok }

func init() {
	snp01.Register(auxAlgorithm{AlgSHA256DAux, pow.Sha256d})
	snp01.Register(auxAlgorithm{AlgScryptAux, pow.Scrypt})
}

// ParentHash computes the parent proof of work of header under an -aux algorithm and returns it byte-reversed, so it
// reads as a big-endian integer: a merged note's H.
func ParentHash(alg string, header *Header) ([32]byte, error) {
	a, ok := snp01.Lookup(alg)
	aa, isAux := a.(auxAlgorithm)
	if !ok || !isAux {
		return [32]byte{}, fmt.Errorf("snp02: %q is not an -aux algorithm", alg)
	}
	return aa.parentHash(header), nil
}

// ProofError is a failed step of SNP-02 §Verification (steps 1–3; step 4, the work, is snp01.ErrWork). Err is the
// cause.
type ProofError struct {
	Step int
	Err  error
}

func (e *ProofError) Error() string {
	return fmt.Sprintf("snp02: verification step %d: %v", e.Step, e.Err)
}
func (e *ProofError) Unwrap() error { return e.Err }

// Errors of verification steps 2 and 3.
var (
	ErrCoinbaseBranch = errors.New("snp02: the coinbase branch does not reach the header's merkle root")
	ErrAuxRoot        = errors.New("snp02: the aux branch from the z-chain hash does not reach the committed root")
	ErrTreeSize       = errors.New("snp02: tree size is not 2^(aux branch length)")
	ErrSlot           = errors.New("snp02: side mask is not the z-chain's slot")
)

// StepOf returns the SNP-02 §Verification step (1–4) that failed a merged note's verification, or 0 when err is not
// a merged-note failure of steps 1–4.
func StepOf(err error) int {
	var pe *ProofError
	if errors.As(err, &pe) {
		return pe.Step
	}
	if errors.Is(err, snp01.ErrWork) {
		return 4
	}
	return 0
}

type auxAlgorithm struct {
	id     string
	parent func(*[32]byte, []byte)
}

func (a auxAlgorithm) ID() string { return a.id }

func (a auxAlgorithm) parentHash(h *Header) [32]byte {
	st := workPool.Get().(*workState)
	st.p.Header = *h
	out := a.parentHashInto(st)
	workPool.Put(st)
	return out
}

// parentHashInto hashes st.p.Header into st.out and returns it byte-reversed. The hash functions see only pooled
// memory, so nothing escapes per call.
func (a auxAlgorithm) parentHashInto(st *workState) (out [32]byte) {
	a.parent(&st.out, st.p.Header[:])
	for i := range 32 {
		out[i] = st.out[31-i]
	}
	return out
}

// workState is the pooled working memory of one merged-note verification.
type workState struct {
	p   Proof
	out [32]byte
}

var workPool = sync.Pool{New: func() any { return new(workState) }}

// Work is SNP-02 §Verification steps 1–3 for a record that passed SNP-01 checks 1–4; it sets H to the byte-reversed
// parent proof of work, which SNP-01 then compares with the target (step 4). It does not allocate on success.
func (a auxAlgorithm) Work(h *[32]byte, rec *snp01.Record, raw []byte) error {
	st := workPool.Get().(*workState)
	defer workPool.Put(st)
	p := &st.p
	if err := unpackProof(p, rec.Nonce); err != nil {
		return &ProofError{Step: 1, Err: err}
	}
	script, err := CoinbaseScript(p.Coinbase)
	if err != nil {
		return &ProofError{Step: 1, Err: err}
	}
	var cbid [32]byte
	pow.Sha256d(&cbid, p.Coinbase)
	if p.CoinbaseBranch.Root(cbid, 0) != p.Header.MerkleRoot() {
		return &ProofError{Step: 2, Err: ErrCoinbaseBranch}
	}
	c, err := FindCommitment(script)
	if err != nil {
		return &ProofError{Step: 3, Err: err}
	}
	height := p.AuxBranch.Len()
	switch {
	case p.AuxBranch.Root(zchainHashRaw(raw, len(rec.Nonce)), p.AuxMask) != c.Root:
		return &ProofError{Step: 3, Err: ErrAuxRoot}
	case c.TreeSize != uint32(1)<<uint(height):
		return &ProofError{Step: 3, Err: ErrTreeSize}
	case p.AuxMask != Slot(c.MerkleNonce, height):
		return &ProofError{Step: 3, Err: ErrSlot}
	}
	*h = a.parentHashInto(st)
	return nil
}

type hasher struct {
	h    hash.Hash
	sum  [32]byte
	zero [2]byte
}

var shaPool = sync.Pool{New: func() any { return &hasher{h: sha256.New()} }}

// zchainHashRaw is SHA-256d of the z-chain header — the record raw with its nonce (of length nonceLen) emptied —
// computed in place, without allocating.
func zchainHashRaw(raw []byte, nonceLen int) [32]byte {
	s := shaPool.Get().(*hasher)
	s.h.Reset()
	s.h.Write(raw[:len(raw)-nonceLen-2])
	s.h.Write(s.zero[:])
	s.h.Sum(s.sum[:0])
	out := sha256.Sum256(s.sum[:])
	shaPool.Put(s)
	return out
}

// ZChainHeader returns the z-chain header of r: the record with nonce length 0 (r's Nonce is ignored).
func ZChainHeader(r snp01.Record) ([]byte, error) {
	r.Nonce = nil
	return r.MarshalBinary()
}

// ZChainHash returns SHA-256d of r's z-chain header — the leaf committed under the z-chain's slot.
func ZChainHash(r snp01.Record) ([32]byte, error) {
	hdr, err := ZChainHeader(r)
	if err != nil {
		return [32]byte{}, err
	}
	var h [32]byte
	pow.Sha256d(&h, hdr)
	return h, nil
}
