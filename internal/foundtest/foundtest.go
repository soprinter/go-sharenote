// Package foundtest builds blocks for the SNP-08 found-event tests and vectors: a parent-chain header mined to its own
// bits, and an aux-chain header with an AuxPoW proof (in its nodes' encoding) linking it to a parent header mined to
// the aux header's bits. Everything derives from a seed byte, so a rerun builds the same bytes.
package foundtest

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/types"
)

// RegtestBits is a regtest chain's bits: about one header in two clears them.
const RegtestBits = 0x207fffff

// HardBits are bits no unmined header clears (1 in 2^32).
const HardBits = 0x1d00ffff

// powHash is the proof of work of header under alg, raw byte order.
func powHash(alg string, header []byte) [32]byte {
	var h [32]byte
	if alg == snp01.AlgScrypt {
		pow.Scrypt(&h, header)
	} else {
		pow.Sha256d(&h, header)
	}
	return h
}

// Clears reports whether header's work under alg clears the target bits encode.
func Clears(alg string, header []byte, bits uint32) bool {
	h := powHash(alg, header)
	var be [32]byte
	for i := range 32 {
		be[i] = h[31-i]
	}
	return snp02.IsBlock(be, bits)
}

// Mine raises h's nonce until its work under alg clears bits, and returns it.
func Mine(alg string, h snp02.Header, bits uint32) snp02.Header {
	for !Clears(alg, h[:], bits) {
		h.SetNonce(h.Nonce() + 1)
	}
	return h
}

// MineFails raises h's nonce until its work under alg does not clear bits (a near miss on easy bits).
func MineFails(alg string, h snp02.Header, bits uint32) snp02.Header {
	for Clears(alg, h[:], bits) {
		h.SetNonce(h.Nonce() + 1)
	}
	return h
}

func filled(b byte) (h [32]byte) {
	for i := range h {
		h[i] = b
	}
	return h
}

// ParentHeader returns a header of chain with bits, its version 4 with the chain's id field (no AuxPoW
// flag), mined when mine is set.
func ParentHeader(chain *types.Chain, bits uint32, seed byte, mine bool) snp02.Header {
	h := snp02.NewHeader(int32(4|chain.VersionField()), filled(seed), filled(seed+1), 1731000000, bits, 0)
	if mine {
		h = Mine(chain.Algorithm, h, bits)
	}
	return h
}

// Coinbase returns a coinbase (no witness) whose one input script is the height push 0x01 0x07 then script, with one
// output of 50 coins to an empty script.
func Coinbase(script []byte) []byte { return PaddedCoinbase(script, 0) }

// PaddedCoinbase is Coinbase whose output script is pad bytes of OP_RETURN data instead of empty, to size a proof.
func PaddedCoinbase(script []byte, pad int) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 1)
	b = append(b, 1)
	b = append(b, make([]byte, 32)...)
	b = binary.LittleEndian.AppendUint32(b, 0xffffffff)
	s := append([]byte{0x01, 0x07}, script...)
	b = snp02.AppendCompactSize(b, uint64(len(s)))
	b = append(b, s...)
	b = binary.LittleEndian.AppendUint32(b, 0xffffffff)
	b = append(b, 1)
	b = binary.LittleEndian.AppendUint64(b, 50_0000_0000)
	b = snp02.AppendCompactSize(b, uint64(pad))
	b = append(b, bytes.Repeat([]byte{0x6a}, pad)...)
	return binary.LittleEndian.AppendUint32(b, 0)
}

// Aux is an aux block and the parts of its AuxPoW, which a test may change before Proof serializes them.
type Aux struct {
	Header         snp02.Header // the aux chain's header
	Coinbase       []byte
	ParentHash     [32]byte
	CoinbaseBranch snp02.Branch
	CoinbaseIndex  uint32
	AuxBranch      snp02.Branch
	AuxIndex       uint32
	Parent         snp02.Header
}

// AuxOptions shape an aux block.
type AuxOptions struct {
	Bits        uint32 // the aux header's bits; 0: RegtestBits
	NoMine      bool   // leave the parent unmined
	ProofSize   int    // when above 0, the coinbase's output is padded so the serialized proof is this many bytes
	ParentChain *types.Chain
	MerkleNonce uint32
}

// AuxBlock builds a block of aux merge-mined under a parent of opt.ParentChain (its version, its algorithm): the aux
// header (AuxPoW flag and aux's chain id set), an aux tree holding it and the z-chain, the parent coinbase committing
// the tree's root, a coinbase branch over one other transaction, and the parent header mined to the aux header's bits.
func AuxBlock(aux *types.Chain, seed byte, opt AuxOptions) (Aux, error) {
	bits := opt.Bits
	if bits == 0 {
		bits = RegtestBits
	}
	var a Aux
	a.Header = snp02.NewHeader(int32(4|aux.AuxPoWFlag|aux.VersionField()), filled(seed), filled(seed+2), 1731000000, bits, 0)
	var auxHash [32]byte
	pow.Sha256d(&auxHash, a.Header[:])
	tree, err := snp02.NewAuxTree(opt.MerkleNonce, map[uint32][32]byte{aux.AuxChainID: auxHash, snp02.ChainID: filled(seed + 3)}, snp02.MaxAuxHeight)
	if err != nil {
		return a, err
	}
	var ok bool
	if a.AuxBranch, a.AuxIndex, ok = tree.Branch(aux.AuxChainID); !ok {
		return a, fmt.Errorf("foundtest: %s not in its tree", aux.ID)
	}
	c := tree.Commitment().Bytes()
	a.Coinbase = Coinbase(c[:])
	if opt.ProofSize > 0 {
		// proof = coinbase + 32 + (1 + 32 + 4) + (compact + 32h + 4) + 80; pad the coinbase until it is exact.
		rest := 32 + 37 + len(snp02.AppendCompactSize(nil, uint64(a.AuxBranch.Len()))) + len(a.AuxBranch) + 4 + 80
		for pad := opt.ProofSize - rest - len(a.Coinbase); pad >= 0; pad-- {
			if cb := PaddedCoinbase(c[:], pad); len(cb)+rest <= opt.ProofSize {
				a.Coinbase = cb
				break
			}
		}
		if len(a.Coinbase)+rest != opt.ProofSize {
			return a, fmt.Errorf("foundtest: no padding gives a %d-byte proof", opt.ProofSize)
		}
	}
	var cbid [32]byte
	pow.Sha256d(&cbid, a.Coinbase)
	a.CoinbaseBranch = snp02.CoinbaseBranch([][32]byte{filled(seed + 4)})
	p := opt.ParentChain
	a.Parent = snp02.NewHeader(int32(4|p.VersionField()), filled(seed+5), a.CoinbaseBranch.Root(cbid, 0), 1731000000, bits, 0)
	if !opt.NoMine {
		a.Parent = Mine(aux.Algorithm, a.Parent, bits)
	}
	pow.Sha256d(&a.ParentHash, a.Parent[:])
	return a, nil
}

// Proof serializes a's AuxPoW: coinbase, parent hash, coinbase branch and index, aux branch and index, parent header.
func (a *Aux) Proof() []byte {
	var b bytes.Buffer
	b.Write(a.Coinbase)
	b.Write(a.ParentHash[:])
	out := snp02.AppendCompactSize(b.Bytes(), uint64(a.CoinbaseBranch.Len()))
	out = append(out, a.CoinbaseBranch...)
	out = binary.LittleEndian.AppendUint32(out, a.CoinbaseIndex)
	out = snp02.AppendCompactSize(out, uint64(a.AuxBranch.Len()))
	out = append(out, a.AuxBranch...)
	out = binary.LittleEndian.AppendUint32(out, a.AuxIndex)
	return append(out, a.Parent[:]...)
}

// Remine re-mines the parent header after a change to it, keeping its bits' target the aux header's.
func (a *Aux) Remine(alg string) {
	a.Parent.SetNonce(0)
	a.Parent = Mine(alg, a.Parent, binary.LittleEndian.Uint32(a.Header[72:]))
	pow.Sha256d(&a.ParentHash, a.Parent[:])
}

// BlockHash returns the display hex of header's SHA-256d.
func BlockHash(header []byte) string {
	var h [32]byte
	pow.Sha256d(&h, header)
	var d [32]byte
	for i := range 32 {
		d[i] = h[31-i]
	}
	return fmt.Sprintf("%x", d)
}
