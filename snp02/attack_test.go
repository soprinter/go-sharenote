package snp02

import (
	"errors"
	"math/rand/v2"
	"sync"
	"testing"
)

// Attack and misuse cases of plan-nspd §17 (aux height cap, Replace, Clone).

// TestAuxHeightCapExhaustion: 256 ids with distinct lowest 8 bits fill a height-8 tree; a 257th id, whatever it is,
// shares its lowest 8 bits with one of them and is refused at the cap, as is any set needing height 9.
func TestAuxHeightCapExhaustion(t *testing.T) {
	ids := make([]uint32, 256)
	chains := map[uint32][32]byte{}
	for i := range ids {
		ids[i] = uint32(i) | uint32(i)<<8 // distinct lowest 8 bits, high bits varied
		chains[ids[i]] = [32]byte{byte(i)}
	}
	if h, err := HeightFor(ids, MaxAuxHeight); err != nil || h != 8 {
		t.Fatal(h, err)
	}
	tree, err := NewAuxTree(0xdeadbeef, chains, MaxAuxHeight)
	if err != nil || tree.Height != 8 {
		t.Fatal(err)
	}
	for id, leaf := range chains {
		br, slot, ok := tree.Branch(id)
		if !ok || br.Len() != 8 || br.Root(leaf, slot) != tree.Root() {
			t.Fatal("full tree branch", id)
		}
	}
	r := rand.New(rand.NewPCG(21, 22))
	for range 200 {
		extra := r.Uint32()
		for _, id := range ids {
			if id == extra {
				extra++
			}
		}
		_, err := HeightFor(append(ids, extra), MaxAuxHeight)
		var ce *CollisionError
		if !errors.As(err, &ce) || ce.A&0xff != ce.B&0xff || (ce.A != extra && ce.B != extra) {
			t.Fatalf("257th id %x: %v", extra, err)
		}
	}
	// A set the full range separates only at height 9: refused at the cap, built when the caller allows 9.
	if _, err := NewAuxTree(0, map[uint32][32]byte{0x0062: {}, 0x0162: {}}, MaxAuxHeight); !errors.Is(err, ErrSlotsCollide) {
		t.Fatal(err)
	}
	if tr, err := NewAuxTree(0, map[uint32][32]byte{0x0062: {}, 0x0162: {}}, 9); err != nil || tr.Height != 9 {
		t.Fatal(err)
	}
}

// TestHeightForAdversarialOrder: the height and the colliding pair do not depend on the order ids are given in.
func TestHeightForAdversarialOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(23, 24))
	for range 500 {
		ids := make([]uint32, 2+r.IntN(10))
		for i := range ids {
			ids[i] = r.Uint32() & (1<<uint(4+r.IntN(8)) - 1)
		}
		h1, e1 := HeightFor(ids, MaxAuxHeight)
		r.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
		h2, e2 := HeightFor(ids, MaxAuxHeight)
		if h1 != h2 || (e1 == nil) != (e2 == nil) || e1 != nil && e1.Error() != e2.Error() {
			t.Fatalf("%x: %d %v / %d %v", ids, h1, e1, h2, e2)
		}
	}
}

// TestReplaceMisuse: Replace on a clone leaves the original; a branch taken before Replace still proves the replaced
// chain's new leaf but is stale for every other chain; an id outside the tree is refused without touching it.
func TestReplaceMisuse(t *testing.T) {
	chains := map[uint32][32]byte{}
	for i, id := range registryIDs {
		chains[id] = [32]byte{byte(i + 1)}
	}
	tree, err := NewAuxTree(77, chains, MaxAuxHeight)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root()
	old := map[uint32]Branch{}
	for id := range chains {
		old[id], _, _ = tree.Branch(id)
	}
	clone := tree.Clone()
	if err := clone.Replace(0x62, [32]byte{0xaa}); err != nil {
		t.Fatal(err)
	}
	if tree.Root() != root || clone.Root() == root {
		t.Fatal("Replace on a clone reached the original")
	}
	// Unknown ids, including the z-chain's lowest bits on another id, leave the tree as it was.
	for _, id := range []uint32{ChainID ^ 0x10000, 0, 0xffffffff, 0x62 | 1<<16} {
		if err := tree.Replace(id, [32]byte{0xbb}); !errors.Is(err, ErrNotInTree) || tree.Root() != root {
			t.Fatal(id, err)
		}
	}
	if err := tree.Replace(ChainID, [32]byte{0xcc}); err != nil {
		t.Fatal(err)
	}
	for id, br := range old {
		_, slot, _ := tree.Branch(id)
		leaf := chains[id]
		if id == ChainID {
			leaf = [32]byte{0xcc}
		}
		if got := br.Root(leaf, slot); (got == tree.Root()) != (id == ChainID) {
			t.Fatalf("old branch of 0x%X: proves the new root %v", id, got == tree.Root())
		}
	}
	// Replacing a leaf with its own value is a no-op.
	now := tree.Root()
	if err := tree.Replace(ChainID, [32]byte{0xcc}); err != nil || tree.Root() != now {
		t.Fatal("idempotent")
	}
}

// TestReplaceConcurrentClones: each goroutine replaces leaves in its own clone while others read the shared tree
// (run with -race): the shared tree never changes and each clone equals a fresh build of its leaves.
func TestReplaceConcurrentClones(t *testing.T) {
	chains := map[uint32][32]byte{}
	for i, id := range registryIDs {
		chains[id] = [32]byte{byte(i)}
	}
	shared, _ := NewAuxTree(5, chains, MaxAuxHeight)
	root := shared.Root()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			mine := shared.Clone()
			leaves := map[uint32][32]byte{}
			for id, l := range chains {
				leaves[id] = l
			}
			for i := range 100 {
				id := registryIDs[(g+i)%len(registryIDs)]
				leaves[id] = [32]byte{byte(g), byte(i)}
				if err := mine.Replace(id, leaves[id]); err != nil {
					t.Error(err)
					return
				}
				if shared.Root() != root {
					t.Error("shared tree changed")
					return
				}
				if br, slot, _ := shared.Branch(ChainID); br.Root(chains[ChainID], slot) != root {
					t.Error("shared branch")
					return
				}
			}
			fresh, _ := NewAuxTree(5, leaves, MaxAuxHeight)
			if fresh.Root() != mine.Root() {
				t.Error("clone after replaces differs from a rebuild")
			}
		})
	}
	wg.Wait()
}

// FuzzReplace: any sequence of replaces equals a rebuild, and an id outside the tree is refused.
func FuzzReplace(f *testing.F) {
	f.Add(uint32(1), []byte{0, 1, 2, 3, 4, 5})
	f.Fuzz(func(t *testing.T, nonce uint32, ops []byte) {
		chains := map[uint32][32]byte{}
		for _, id := range registryIDs {
			chains[id] = [32]byte{}
		}
		tree, err := NewAuxTree(nonce, chains, MaxAuxHeight)
		if err != nil {
			t.Fatal(err)
		}
		for i, op := range ops {
			if op == 0xff {
				if err := tree.Replace(0x7777, [32]byte{op}); !errors.Is(err, ErrNotInTree) {
					t.Fatal(err)
				}
				continue
			}
			id := registryIDs[int(op)%len(registryIDs)]
			chains[id] = [32]byte{op, byte(i)}
			if err := tree.Replace(id, chains[id]); err != nil {
				t.Fatal(err)
			}
		}
		fresh, _ := NewAuxTree(nonce, chains, MaxAuxHeight)
		if fresh.Root() != tree.Root() {
			t.Fatal("replaces differ from a rebuild")
		}
	})
}
