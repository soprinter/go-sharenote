package snp02

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
)

// ChainID is the z-chain's chain id, ASCII "SN".
const ChainID uint32 = 0x534E

// MaxBranch is the most hashes a coinbase or aux branch may hold.
const MaxBranch = 30

// Marker is the 4 bytes that open the commitment in the first input's script.
var Marker = [4]byte{0xFA, 0xBE, 0x6D, 0x6D}

// CommitmentSize is the size of the commitment: marker, root, tree size and merkle nonce.
const CommitmentSize = 44

// SlotOf returns the slot of chainID in an aux tree of height h with merkle nonce n — every step on uint32,
// wrapping (SNP-02 §Commitment).
func SlotOf(chainID, n uint32, h int) uint32 {
	r := n
	r = r*1103515245 + 12345
	r += chainID
	r = r*1103515245 + 12345
	return r % (uint32(1) << uint(h))
}

// Slot returns the z-chain's slot (chain id 0x534E) for merkle nonce n in a tree of height h.
func Slot(n uint32, h int) uint32 { return SlotOf(ChainID, n, h) }

// Branch is a merkle branch: concatenated 32-byte sibling hashes, from the leaf up.
type Branch []byte

// NewBranch concatenates hashes into a Branch.
func NewBranch(hashes ...[32]byte) Branch {
	b := make(Branch, 0, 32*len(hashes))
	for _, h := range hashes {
		b = append(b, h[:]...)
	}
	return b
}

// Len returns the number of hashes.
func (b Branch) Len() int { return len(b) / 32 }

// At returns hash i.
func (b Branch) At(i int) (h [32]byte) {
	copy(h[:], b[32*i:])
	return h
}

// Hashes returns the hashes as arrays.
func (b Branch) Hashes() [][32]byte {
	out := make([][32]byte, b.Len())
	for i := range out {
		out[i] = b.At(i)
	}
	return out
}

// Root climbs the branch from leaf: at step i the running hash is on the right when (mask >> i) & 1 is 1, and each
// step is SHA-256d(left ‖ right). All hashes are raw output bytes.
func (b Branch) Root(leaf [32]byte, mask uint32) [32]byte {
	var buf [64]byte
	h := leaf
	for i := 0; i < b.Len(); i++ {
		sib := b[32*i : 32*i+32]
		if mask>>uint(i)&1 == 1 {
			copy(buf[:32], sib)
			copy(buf[32:], h[:])
		} else {
			copy(buf[:32], h[:])
			copy(buf[32:], sib)
		}
		pow.Sha256d(&h, buf[:])
	}
	return h
}

// Commitment is what the parent coinbase's first input script carries after the marker.
type Commitment struct {
	Root        [32]byte // the aux merkle root, raw SHA-256d bytes (written byte-reversed)
	TreeSize    uint32   // 2^h
	MerkleNonce uint32
}

// Bytes returns the 44-byte commitment: FA BE 6D 6D, the root byte-reversed, the tree size and the merkle nonce,
// both little-endian.
func (c Commitment) Bytes() (b [CommitmentSize]byte) {
	copy(b[:4], Marker[:])
	for i := range 32 {
		b[4+i] = c.Root[31-i]
	}
	binary.LittleEndian.PutUint32(b[36:], c.TreeSize)
	binary.LittleEndian.PutUint32(b[40:], c.MerkleNonce)
	return b
}

// Errors of FindCommitment.
var (
	ErrMarkerCount = errors.New("snp02: FA BE 6D 6D does not occur exactly once in the first input's script")
	ErrMarkerRoom  = errors.New("snp02: the script ends before the commitment does")
)

// FindCommitment reads the commitment from a first input script: the marker must occur exactly once and be followed,
// within the script, by the 40 bytes of root, tree size and merkle nonce.
func FindCommitment(script []byte) (Commitment, error) {
	i := bytes.Index(script, Marker[:])
	if i < 0 || bytes.Index(script[i+4:], Marker[:]) >= 0 {
		return Commitment{}, ErrMarkerCount
	}
	if len(script)-i < CommitmentSize {
		return Commitment{}, ErrMarkerRoom
	}
	var c Commitment
	for k := range 32 {
		c.Root[k] = script[i+4+31-k]
	}
	c.TreeSize = binary.LittleEndian.Uint32(script[i+36:])
	c.MerkleNonce = binary.LittleEndian.Uint32(script[i+40:])
	return c, nil
}

// AuxTree is an aux merkle tree holding several merged chains' hashes, each at its slot.
type AuxTree struct {
	Height      int
	MerkleNonce uint32
	levels      [][][32]byte // levels[0] = leaves
	slots       map[uint32]uint32
}

// ErrSlotsCollide is returned when no height up to MaxBranch separates the chains' slots.
var ErrSlotsCollide = errors.New("snp02: chain ids share their lowest bits at every height")

// NewAuxTree builds the smallest tree in which every chain's slot differs (SNP-02 §Building step 2): chains maps a
// chain id to its block hash; empty leaves hold zero bytes. With the z-chain alone the height is 0 and its hash is
// the root.
func NewAuxTree(merkleNonce uint32, chains map[uint32][32]byte) (*AuxTree, error) {
	if len(chains) == 0 {
		return nil, fmt.Errorf("snp02: an aux tree needs at least one chain")
	}
	for h := 0; h <= MaxBranch; h++ {
		slots := make(map[uint32]uint32, len(chains))
		used := make(map[uint32]bool, len(chains))
		ok := true
		for id := range chains {
			s := SlotOf(id, merkleNonce, h)
			if used[s] {
				ok = false
				break
			}
			used[s], slots[id] = true, s
		}
		if !ok {
			continue
		}
		leaves := make([][32]byte, 1<<uint(h))
		for id, hash := range chains {
			leaves[slots[id]] = hash
		}
		t := &AuxTree{Height: h, MerkleNonce: merkleNonce, levels: [][][32]byte{leaves}, slots: slots}
		var buf [64]byte
		for lvl := leaves; len(lvl) > 1; {
			next := make([][32]byte, len(lvl)/2)
			for i := range next {
				copy(buf[:32], lvl[2*i][:])
				copy(buf[32:], lvl[2*i+1][:])
				pow.Sha256d(&next[i], buf[:])
			}
			t.levels = append(t.levels, next)
			lvl = next
		}
		return t, nil
	}
	return nil, ErrSlotsCollide
}

// Root returns the tree's root.
func (t *AuxTree) Root() [32]byte { return t.levels[len(t.levels)-1][0] }

// Commitment returns the tree's commitment.
func (t *AuxTree) Commitment() Commitment {
	return Commitment{Root: t.Root(), TreeSize: 1 << uint(t.Height), MerkleNonce: t.MerkleNonce}
}

// Branch returns the branch of chainID's leaf and its slot, the side mask.
func (t *AuxTree) Branch(chainID uint32) (Branch, uint32, bool) {
	slot, ok := t.slots[chainID]
	if !ok {
		return nil, 0, false
	}
	b := make(Branch, 0, 32*t.Height)
	idx := slot
	for lvl := 0; lvl < t.Height; lvl++ {
		sib := t.levels[lvl][idx^1]
		b = append(b, sib[:]...)
		idx >>= 1
	}
	return b, slot, true
}

// CoinbaseBranch returns the coinbase's merkle branch (side mask 0) given the ids of the block's other transactions
// in order, as raw SHA-256d bytes; an odd level pairs its last hash with itself, as in Bitcoin.
func CoinbaseBranch(txids [][32]byte) Branch {
	b := Branch{}
	level := append([][32]byte{{}}, txids...) // slot 0 is the coinbase, a placeholder: its siblings never depend on it
	var buf [64]byte
	for len(level) > 1 {
		b = append(b, level[1][:]...)
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		for i := 1; i < len(next); i++ {
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			pow.Sha256d(&next[i], buf[:])
		}
		level = next
	}
	return b
}
