package snp02

import (
	"errors"
	"math/rand/v2"
	"testing"
)

// The registry's chain ids: the z-chain, dogecoin, pepecoin, bellscoin, trumpow and flokicoin.
var registryIDs = []uint32{ChainID, 0x62, 0x3f, 0x10, 0xa8, 0x21}

func TestHeightForRegistry(t *testing.T) {
	h, err := HeightFor(registryIDs, MaxAuxHeight)
	if err != nil || h != 4 {
		t.Fatalf("today's chains with the z-chain need height 4, got %d, %v", h, err)
	}
	if h, err := HeightFor([]uint32{ChainID}, MaxAuxHeight); err != nil || h != 0 {
		t.Fatal(h, err)
	}
}

func TestHeightForCap(t *testing.T) {
	// 0x534E and 0x544E agree in their lowest 8 bits (0x4E): refused at the cap, separated at height 9.
	ids := []uint32{0x544E, ChainID}
	_, err := HeightFor(ids, MaxAuxHeight)
	var ce *CollisionError
	if !errors.As(err, &ce) || !errors.Is(err, ErrSlotsCollide) || ce.A != ChainID || ce.B != 0x544E || ce.Max != 8 {
		t.Fatalf("%v", err)
	}
	if ce.Error() != "snp02: chain ids 0x534E and 0x544E share their lowest 8 bits: no aux tree up to height 8 gives them separate slots" {
		t.Fatal(ce.Error())
	}
	if h, err := HeightFor(ids, 9); err != nil || h != 9 {
		t.Fatal(h, err)
	}
	if _, err := NewAuxTree(0, map[uint32][32]byte{0x544E: {}, ChainID: {}}, MaxAuxHeight); !errors.As(err, &ce) {
		t.Fatal(err)
	}
	if _, err := HeightFor([]uint32{7, 7}, MaxAuxHeight); !errors.As(err, &ce) || ce.A != 7 || ce.B != 7 {
		t.Fatal(err)
	}
	for _, bad := range []int{-1, MaxBranch + 1} {
		if _, err := HeightFor(registryIDs, bad); err == nil || errors.Is(err, ErrSlotsCollide) {
			t.Fatal(bad, err)
		}
	}
	if _, err := HeightFor(nil, MaxAuxHeight); err == nil {
		t.Fatal("no ids")
	}
}

// TestHeightForProperty: the height is the smallest separating one, slots differ there for every nonce, and a
// refused set really collides at the cap.
func TestHeightForProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		ids := make([]uint32, 1+r.IntN(8))
		for i := range ids {
			ids[i] = r.Uint32() >> r.IntN(32)
		}
		maxH := r.IntN(MaxAuxHeight + 1)
		h, err := HeightFor(ids, maxH)
		separates := func(h int, nonce uint32) bool {
			seen := map[uint32]bool{}
			for _, id := range ids {
				s := SlotOf(id, nonce, h)
				if seen[s] {
					return false
				}
				seen[s] = true
			}
			return true
		}
		nonce := r.Uint32()
		if err != nil {
			var ce *CollisionError
			if !errors.As(err, &ce) || ce.A&(1<<uint(maxH)-1) != ce.B&(1<<uint(maxH)-1) || separates(maxH, nonce) {
				t.Fatalf("ids %x cap %d: %v", ids, maxH, err)
			}
			continue
		}
		if h > maxH || !separates(h, nonce) || (h > 0 && separates(h-1, nonce) && separates(h-1, nonce+1)) {
			t.Fatalf("ids %x: height %d", ids, h)
		}
	}
}

func TestReplaceAndClone(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	leaf := func() (h [32]byte) {
		for i := range h {
			h[i] = byte(r.Uint32())
		}
		return h
	}
	chains := map[uint32][32]byte{}
	for _, id := range registryIDs {
		chains[id] = leaf()
	}
	tree, err := NewAuxTree(r.Uint32(), chains, MaxAuxHeight)
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		id := registryIDs[r.IntN(len(registryIDs))]
		snapshot := tree.Clone()
		before := tree.Root()
		chains[id] = leaf()
		if err := tree.Replace(id, chains[id]); err != nil {
			t.Fatal(err)
		}
		fresh, _ := NewAuxTree(tree.MerkleNonce, chains, MaxAuxHeight)
		if tree.Root() != fresh.Root() || snapshot.Root() != before {
			t.Fatal("Replace equals a rebuild, and a clone is not changed by it")
		}
		for cid, l := range chains {
			br, slot, _ := tree.Branch(cid)
			if br.Root(l, slot) != tree.Root() {
				t.Fatal("branch after replace", cid)
			}
		}
	}
	if err := tree.Replace(0x7777, [32]byte{}); !errors.Is(err, ErrNotInTree) {
		t.Fatal(err)
	}
	alone, _ := NewAuxTree(1, map[uint32][32]byte{ChainID: {}}, MaxAuxHeight)
	if err := alone.Replace(ChainID, [32]byte{9}); err != nil || alone.Root() != [32]byte{9} {
		t.Fatal("height 0: the leaf is the root")
	}
	if n := testing.AllocsPerRun(100, func() { _ = tree.Replace(ChainID, [32]byte{1}) }); n != 0 {
		t.Fatalf("Replace allocates %v", n)
	}
}

func FuzzHeightFor(f *testing.F) {
	f.Add(uint32(ChainID), uint32(0x62), uint32(0x10), uint8(8))
	f.Add(uint32(0x544E), uint32(ChainID), uint32(0), uint8(8))
	f.Fuzz(func(t *testing.T, a, b, c uint32, maxH uint8) {
		h, err := HeightFor([]uint32{a, b, c}, int(maxH%(MaxBranch+2)))
		if err != nil {
			return
		}
		m := uint32(1)<<uint(h) - 1
		if a&m == b&m || a&m == c&m || b&m == c&m {
			t.Fatalf("height %d does not separate %x %x %x", h, a, b, c)
		}
	})
}
