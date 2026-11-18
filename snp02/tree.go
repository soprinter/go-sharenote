package snp02

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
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
	if i < 0 || bytes.Contains(script[i+4:], Marker[:]) {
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

// MaxAuxHeight is the highest aux tree a group of merged chains may need: 8, at most 256 leaves and an aux branch of
// at most 256 bytes. Today's chains with the z-chain need height 4; a chain set that cannot be separated within 8 is
// refused when it is configured, never when a template is built.
const MaxAuxHeight = 8

// AuxTree is an aux merkle tree holding several merged chains' hashes, each at its slot. Replace changes a leaf in
// place; a tree read by several goroutines is cloned first (Clone).
type AuxTree struct {
	Height      int
	MerkleNonce uint32
	levels      [][][32]byte // levels[0] = leaves
	slots       map[uint32]uint32
}

// ErrSlotsCollide is matched (errors.Is) by every *CollisionError.
var ErrSlotsCollide = errors.New("snp02: chain ids share their lowest bits at every allowed height")

// CollisionError names two chain ids no aux tree of height up to Max separates: a slot depends on the merkle nonce
// and the id's lowest h bits only, and the nonce shifts every slot alike, so two ids equal in their lowest Max bits
// share a slot at every height up to Max, whatever the nonce.
type CollisionError struct {
	A, B uint32 // A < B, or A == B for an id listed twice
	Max  int
}

func (e *CollisionError) Error() string {
	if e.A == e.B {
		return fmt.Sprintf("snp02: chain id 0x%X is listed twice", e.A)
	}
	return fmt.Sprintf("snp02: chain ids 0x%X and 0x%X share their lowest %d bits: no aux tree up to height %d gives them separate slots",
		e.A, e.B, e.Max, e.Max)
}

// Is makes errors.Is(err, ErrSlotsCollide) hold.
func (e *CollisionError) Is(target error) bool { return target == ErrSlotsCollide }

// HeightFor returns the smallest aux tree height, at most maxHeight (0 to MaxBranch), at which every id has its own
// slot (SNP-02 §Building step 2). Slots differ at height h exactly when the ids differ in their lowest h bits, for
// every merkle nonce, so the height depends on the ids alone. Ids no height up to maxHeight separates — or an id
// listed twice — give a *CollisionError naming the first such pair in sorted order.
func HeightFor(ids []uint32, maxHeight int) (int, error) {
	if maxHeight < 0 || maxHeight > MaxBranch {
		return 0, fmt.Errorf("snp02: maximum aux tree height %d is outside 0 to %d", maxHeight, MaxBranch)
	}
	if len(ids) == 0 {
		return 0, errors.New("snp02: an aux tree needs at least one chain")
	}
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return 0, &CollisionError{A: sorted[i], B: sorted[i], Max: maxHeight}
		}
	}
	seen := make(map[uint32]uint32, len(ids))
	for h := 0; h <= maxHeight; h++ {
		clear(seen)
		mask := uint32(1)<<uint(h) - 1
		ok := true
		for _, id := range sorted {
			if _, dup := seen[id&mask]; dup {
				ok = false
				break
			}
			seen[id&mask] = id
		}
		if ok {
			return h, nil
		}
	}
	mask := uint32(1)<<uint(maxHeight) - 1
	clear(seen)
	for _, id := range sorted {
		if first, dup := seen[id&mask]; dup {
			return 0, &CollisionError{A: first, B: id, Max: maxHeight}
		}
		seen[id&mask] = id
	}
	panic("snp02: HeightFor found no colliding pair") // the loop above returned unless one exists
}

// NewAuxTree builds the smallest tree, of height at most maxHeight (MaxAuxHeight for a group of merged chains), in
// which every chain's slot differs (SNP-02 §Building step 2; HeightFor): chains maps a chain id to its block hash;
// empty leaves hold zero bytes. With the z-chain alone the height is 0 and its hash is the root. Chains no height up
// to maxHeight separates give a *CollisionError.
func NewAuxTree(merkleNonce uint32, chains map[uint32][32]byte, maxHeight int) (*AuxTree, error) {
	ids := make([]uint32, 0, len(chains))
	for id := range chains {
		ids = append(ids, id)
	}
	h, err := HeightFor(ids, maxHeight)
	if err != nil {
		return nil, err
	}
	slots := make(map[uint32]uint32, len(chains))
	leaves := make([][32]byte, 1<<uint(h))
	for id, hash := range chains {
		s := SlotOf(id, merkleNonce, h)
		slots[id] = s
		leaves[s] = hash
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

// ErrNotInTree is returned by Replace for a chain id the tree does not hold.
var ErrNotInTree = errors.New("snp02: the chain id has no slot in this aux tree")

// Replace sets chainID's leaf to hash and rehashes its path to the root: Height hashes, no allocation. Branches taken
// before it are stale for every chain whose path crosses the changed one.
func (t *AuxTree) Replace(chainID uint32, hash [32]byte) error {
	slot, ok := t.slots[chainID]
	if !ok {
		return ErrNotInTree
	}
	t.levels[0][slot] = hash
	var buf [64]byte
	idx := slot
	for lvl := 0; lvl < t.Height; lvl++ {
		pair := idx &^ 1
		copy(buf[:32], t.levels[lvl][pair][:])
		copy(buf[32:], t.levels[lvl][pair+1][:])
		idx >>= 1
		pow.Sha256d(&t.levels[lvl+1][idx], buf[:])
	}
	return nil
}

// Clone returns a deep copy of t, for a caller that replaces leaves while others read t.
func (t *AuxTree) Clone() *AuxTree {
	c := &AuxTree{Height: t.Height, MerkleNonce: t.MerkleNonce, levels: make([][][32]byte, len(t.levels)),
		slots: maps.Clone(t.slots)}
	for i, l := range t.levels {
		c.levels[i] = slices.Clone(l)
	}
	return c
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
