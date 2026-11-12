package sharenote

import (
	"fmt"
	"math/big"
	"testing"
)

func mustHash(t *testing.T, hexstr string) *big.Int {
	t.Helper()
	h, ok := new(big.Int).SetString(hexstr, 16)
	if !ok {
		t.Fatalf("bad hash hex %q", hexstr)
	}
	return h
}

// TestLargestRemainderSplitGolden reproduces the normative reward split of
// vectors/accounting-split.json (NIP-SN §Z-Arithmetic / A6): reward 1_000_000
// apportioned across three sha256d proof hashes must yield exactly
// 337008 / 483328 / 179664, and the slices MUST sum to the reward.
func TestLargestRemainderSplitGolden(t *testing.T) {
	hashes := []*big.Int{
		mustHash(t, "001e90fca8a12cd4992ba09072ba5ff8242939aa6b1089d0f43e54bc85228bf4"),
		mustHash(t, "0015501acee2de7496c479c253d7a092052caf0876381cf4f4e575885c5868f9"),
		mustHash(t, "003955dc1f3a34b9bffb0dadc17033201336f1ddfd8317b84c33f73d278e37f9"),
	}
	reward := big.NewInt(1_000_000)
	want := []int64{337008, 483328, 179664}

	amounts, err := SplitReward(reward, hashes)
	if err != nil {
		t.Fatal(err)
	}
	sum := new(big.Int)
	for i, a := range amounts {
		if a.Int64() != want[i] {
			t.Fatalf("slice %d amount = %s, want %d", i, a.String(), want[i])
		}
		sum.Add(sum, a)
	}
	if sum.Cmp(reward) != 0 {
		t.Fatalf("Σ amount = %s, want %s (reward)", sum.String(), reward.String())
	}

	// The same amounts via the low-level LargestRemainderSplit (explicit weights
	// and H tie-keys) — the API a multi-note slice uses.
	weights := make([]*big.Int, len(hashes))
	for i, h := range hashes {
		w, err := Weight(h)
		if err != nil {
			t.Fatal(err)
		}
		weights[i] = w
	}
	amounts2, err := LargestRemainderSplit(reward, weights, hashes)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range amounts2 {
		if a.Int64() != want[i] {
			t.Fatalf("LargestRemainderSplit slice %d = %s, want %d", i, a.String(), want[i])
		}
	}
}

// TestLargestRemainderSplitConserves checks the invariant that distinguishes the
// normative split from Work.Payout: the slices sum EXACTLY to the reward (the
// leftover is distributed, never dropped), across a range of rewards.
func TestLargestRemainderSplitConserves(t *testing.T) {
	hashes := []*big.Int{
		mustHash(t, "001e90fca8a12cd4992ba09072ba5ff8242939aa6b1089d0f43e54bc85228bf4"),
		mustHash(t, "0015501acee2de7496c479c253d7a092052caf0876381cf4f4e575885c5868f9"),
		mustHash(t, "003955dc1f3a34b9bffb0dadc17033201336f1ddfd8317b84c33f73d278e37f9"),
	}
	for _, r := range []int64{1, 7, 100, 999_999, 1_000_000, 1_000_003} {
		amounts, err := SplitReward(big.NewInt(r), hashes)
		if err != nil {
			t.Fatal(err)
		}
		sum := new(big.Int)
		for _, a := range amounts {
			sum.Add(sum, a)
		}
		if sum.Int64() != r {
			t.Fatalf("reward %d: Σ amount = %s != reward", r, sum.String())
		}
	}

	// Error paths.
	if _, err := SplitReward(big.NewInt(10), []*big.Int{big.NewInt(0)}); err == nil {
		t.Fatal("expected error for non-positive hash")
	}
	if _, err := LargestRemainderSplit(big.NewInt(10), nil, nil); err == nil {
		t.Fatal("expected error for empty split")
	}
	if _, err := LargestRemainderSplit(big.NewInt(-1), []*big.Int{big.NewInt(1)}, []*big.Int{big.NewInt(1)}); err == nil {
		t.Fatal("expected error for negative reward")
	}
}

// TestLabelLowercaseAndLattice locks in GOSN-0004: Note.Label (and the exported
// TargetToLabel) emit lowercase "z" per §Wire Conventions, and the exact integer
// label<->target map is a bijection on the canonical lattice (matching
// vectors/check.py). It also pins the worked Sharenote achieved label (20z67)
// and the watchtower aggregate total (12z63).
func TestLabelLowercaseAndLattice(t *testing.T) {
	// Lowercase emission.
	for _, l := range []string{"34Z10", "0Z00", "1Z99", "247Z00"} {
		n, err := ParseLabel(l) // parse accepts any case
		if err != nil {
			t.Fatalf("ParseLabel(%q): %v", l, err)
		}
		if got := n.Label(); got != toLower(got) {
			t.Fatalf("Label() must be lowercase, got %q", got)
		}
	}
	if got := TargetToLabel(mustHash(t, "0000100000000000000000000000000000000000000000000000000000000000")); got != "20z00" {
		t.Fatalf("TargetToLabel = %q, want 20z00", got)
	}

	// Bijection on the canonical lattice (as check.py asserts for z in [1,247]).
	for z := 1; z <= 247; z++ {
		for cc := 0; cc <= 99; cc++ {
			label := labelOf(z, cc)
			target, err := LabelToTarget(label)
			if err != nil {
				t.Fatalf("LabelToTarget(%s): %v", label, err)
			}
			if back := TargetToLabel(target); back != label {
				t.Fatalf("lattice bijection: %s -> %s", label, back)
			}
		}
	}

	// Achieved label of the worked Sharenote H (sharenote-1733.json): 20z67.
	H := mustHash(t, "00000a0a2db7ab7df41f588a217ca4acdff274854364e98e94848364528b2a3d")
	if got := TargetToLabel(H); got != "20z67" {
		t.Fatalf("achieved label = %q, want 20z67", got)
	}

	// Aggregate total of the three golden notes (watchtower-accept-reject.json):
	// the deduped D-sum renders to 12z63 via DifficultyToLabel.
	dSum := new(big.Rat)
	for _, hexstr := range []string{
		"001e90fca8a12cd4992ba09072ba5ff8242939aa6b1089d0f43e54bc85228bf4",
		"0015501acee2de7496c479c253d7a092052caf0876381cf4f4e575885c5868f9",
		"003955dc1f3a34b9bffb0dadc17033201336f1ddfd8317b84c33f73d278e37f9",
	} {
		d := new(big.Rat).SetFrac(two256, mustHash(t, hexstr))
		dSum.Add(dSum, d)
	}
	if got := DifficultyToLabel(dSum); got != "12z63" {
		t.Fatalf("aggregate total = %q, want 12z63", got)
	}

	// z = 0 is unrepresentable (target overflow).
	if _, err := LabelToTarget("0z00"); err == nil {
		t.Fatal("expected error for z=0 label (target overflow)")
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func labelOf(z, cc int) string {
	return fmt.Sprintf("%dz%02d", z, cc)
}
