package snp08

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/types"
)

// AuxPoW is a block's proof in the AuxPoW merge scheme (types.MergeAuxPoW), serialized as its nodes do: the parent
// coinbase (without witness data), the parent block's hash (carried, not checked — as by the nodes), the coinbase's
// merkle branch and index, the aux branch and slot, and the parent header.
type AuxPoW struct {
	Coinbase       []byte
	ParentHash     [32]byte
	CoinbaseBranch snp02.Branch
	CoinbaseIndex  uint32
	AuxBranch      snp02.Branch
	AuxIndex       uint32
	Parent         snp02.Header
}

// MaxAuxPoW is the largest serialized AuxPoW proof a reader takes, in bytes: SNP-02's proof bound (snp02.MaxProof,
// 65 535 — a merged note's proof has a u16 length), each branch at most snp02.MaxBranch (30) hashes. A larger one is
// refused before it is decoded (ErrAuxPoWTooLarge, "auxpow-size").
const MaxAuxPoW = snp02.MaxProof

// AuxPoW errors.
var (
	ErrAuxPoWTooLarge = errors.New("snp08: AuxPoW larger than 65535 bytes (auxpow-size)")
	ErrAuxPoWEncoding = errors.New("snp08: AuxPoW is not in the merge scheme's encoding")
	ErrAuxPoWIndex    = errors.New("snp08: AuxPoW coinbase index is not 0")
	ErrAuxPoWBranch   = errors.New("snp08: AuxPoW coinbase branch does not reach the parent's merkle root")
	ErrAuxPoWRoot     = errors.New("snp08: AuxPoW aux branch from the block does not reach the committed root")
	ErrAuxPoWSize     = errors.New("snp08: AuxPoW tree size is not 2^(aux branch length)")
	ErrAuxPoWSlot     = errors.New("snp08: AuxPoW slot is not the chain's slot for the merkle nonce")
	ErrAuxPoWParentID = errors.New("snp08: AuxPoW parent header carries the aux chain's own chain id")
)

// ParseAuxPoW reads a serialized AuxPoW: at most MaxAuxPoW bytes, compact sizes minimally encoded, each branch at most 30 hashes, nothing left
// over. Its slices alias b.
func ParseAuxPoW(b []byte) (AuxPoW, error) {
	var a AuxPoW
	if len(b) > MaxAuxPoW {
		return a, ErrAuxPoWTooLarge
	}
	cb, rest, err := snp02.SplitCoinbase(b)
	if err != nil {
		return a, fmt.Errorf("%w: coinbase: %w", ErrAuxPoWEncoding, err)
	}
	a.Coinbase = cb
	if len(rest) < 32 {
		return a, fmt.Errorf("%w: ends early", ErrAuxPoWEncoding)
	}
	copy(a.ParentHash[:], rest)
	rest = rest[32:]
	if a.CoinbaseBranch, a.CoinbaseIndex, rest, err = auxBranch(rest); err != nil {
		return a, err
	}
	if a.AuxBranch, a.AuxIndex, rest, err = auxBranch(rest); err != nil {
		return a, err
	}
	if len(rest) != snp02.HeaderSize {
		return a, fmt.Errorf("%w: the parent header is not the last 80 bytes", ErrAuxPoWEncoding)
	}
	copy(a.Parent[:], rest)
	return a, nil
}

// auxBranch reads a branch: a compact-size count of at most 30, the hashes, a 4-byte little-endian index.
func auxBranch(b []byte) (snp02.Branch, uint32, []byte, error) {
	n, k, ok := compactSize(b)
	if !ok || n > snp02.MaxBranch {
		return nil, 0, nil, fmt.Errorf("%w: branch length", ErrAuxPoWEncoding)
	}
	b = b[k:]
	if uint64(len(b)) < 32*n+4 {
		return nil, 0, nil, fmt.Errorf("%w: ends early", ErrAuxPoWEncoding)
	}
	br := snp02.Branch(b[: 32*n : 32*n])
	return br, binary.LittleEndian.Uint32(b[32*n:]), b[32*n+4:], nil
}

// compactSize reads a minimally encoded compact size; k is its length.
func compactSize(b []byte) (v uint64, k int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfd:
		if len(b) < 3 {
			return 0, 0, false
		}
		v, k = uint64(binary.LittleEndian.Uint16(b[1:])), 3
		ok = v >= 0xfd
	case 0xfe:
		if len(b) < 5 {
			return 0, 0, false
		}
		v, k = uint64(binary.LittleEndian.Uint32(b[1:])), 5
		ok = v > 0xffff
	case 0xff:
		if len(b) < 9 {
			return 0, 0, false
		}
		v, k = binary.LittleEndian.Uint64(b[1:]), 9
		ok = v > 0xffffffff
	default:
		return uint64(b[0]), 1, true
	}
	return v, k, ok
}

// MarshalBinary returns the serialized proof.
func (a *AuxPoW) MarshalBinary() ([]byte, error) {
	if _, rest, err := snp02.SplitCoinbase(a.Coinbase); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: coinbase", ErrAuxPoWEncoding)
	}
	if len(a.CoinbaseBranch)%32 != 0 || len(a.AuxBranch)%32 != 0 || a.CoinbaseBranch.Len() > snp02.MaxBranch ||
		a.AuxBranch.Len() > snp02.MaxBranch {
		return nil, fmt.Errorf("%w: branch", ErrAuxPoWEncoding)
	}
	out := append([]byte{}, a.Coinbase...)
	out = append(out, a.ParentHash[:]...)
	out = snp02.AppendCompactSize(out, uint64(a.CoinbaseBranch.Len()))
	out = append(out, a.CoinbaseBranch...)
	out = binary.LittleEndian.AppendUint32(out, a.CoinbaseIndex)
	out = snp02.AppendCompactSize(out, uint64(a.AuxBranch.Len()))
	out = append(out, a.AuxBranch...)
	out = binary.LittleEndian.AppendUint32(out, a.AuxIndex)
	out = append(out, a.Parent[:]...)
	if len(out) > MaxAuxPoW {
		return nil, ErrAuxPoWTooLarge
	}
	return out, nil
}

// Link checks that the proof links the aux block whose hash (raw byte order) is auxHash to its parent header, as the
// chain's nodes check an AuxPoW: the coinbase is the parent block's first transaction (index 0, its branch reaching
// the parent's merkle root); its first input script holds the commitment marker once, followed by the root the aux
// branch climbs to from auxHash at AuxIndex; the tree size is 2^(branch length) and AuxIndex the chain's slot
// (snp02.SlotOf with the chain's AuxChainID and the commitment's merkle nonce); and the parent header does not carry
// the aux chain's own chain id. The parent's work is the caller's to check. Every failure wraps ErrFoundAuxPoW.
func (a *AuxPoW) Link(auxHash [32]byte, chain *types.Chain) error {
	fail := func(err error) error { return fmt.Errorf("%w: %w", ErrFoundAuxPoW, err) }
	if a.CoinbaseIndex != 0 {
		return fail(ErrAuxPoWIndex)
	}
	var cbid [32]byte
	pow.Sha256d(&cbid, a.Coinbase)
	if a.CoinbaseBranch.Root(cbid, 0) != a.Parent.MerkleRoot() {
		return fail(ErrAuxPoWBranch)
	}
	script, err := snp02.CoinbaseScript(a.Coinbase)
	if err != nil {
		return fail(err)
	}
	c, err := snp02.FindCommitment(script)
	if err != nil {
		return fail(err)
	}
	h := a.AuxBranch.Len()
	switch {
	case a.AuxBranch.Root(auxHash, a.AuxIndex) != c.Root:
		return fail(ErrAuxPoWRoot)
	case c.TreeSize != uint32(1)<<uint(h):
		return fail(ErrAuxPoWSize)
	case a.AuxIndex != snp02.SlotOf(chain.AuxChainID, c.MerkleNonce, h):
		return fail(ErrAuxPoWSlot)
	case chain.ChainIDMask != 0 && chain.ReadChainID(uint32(a.Parent.Version())) == chain.AuxChainID:
		return fail(ErrAuxPoWParentID)
	}
	return nil
}
