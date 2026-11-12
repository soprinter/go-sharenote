package snp04

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// TestAccountingSplitVector reproduces vectors/accounting-split.json: the split
// of reward 1_000_000 across three proof hashes recomputes to 337008/483328/
// 179664 and the event round-trips through build/parse.
func TestAccountingSplitVector(t *testing.T) {
	var v struct {
		Algorithm string `json:"algorithm"`
		Reward    int64  `json:"reward"`
		Slices    []struct {
			NoteH  string `json:"note_H"`
			Amount int64  `json:"amount"`
		} `json:"slices"`
	}
	loadVector(t, "accounting-split.json", &v)

	var slices []Slice
	var hashesBySlice [][]*big.Int
	for i, sl := range v.Slices {
		slices = append(slices, Slice{
			Recipient: "item" + string(rune('0'+i)),
			Amount:    big.NewInt(sl.Amount),
			NoteIDs:   []string{"note" + string(rune('0'+i))},
		})
		hashesBySlice = append(hashesBySlice, []*big.Int{hashInt(t, sl.NoteH)})
	}
	split := Split{Algorithm: v.Algorithm, Reward: big.NewInt(v.Reward), Slices: slices}

	if err := split.Verify(hashesBySlice); err != nil {
		t.Fatalf("golden split must verify: %v", err)
	}

	// Build → parse round-trip preserves reward and amounts.
	ev, err := split.Event()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSplit(ev)
	if err != nil {
		t.Fatal(err)
	}
	if got.Reward.Int64() != v.Reward || len(got.Slices) != len(v.Slices) {
		t.Fatalf("round-trip mismatch: reward=%s slices=%d", got.Reward, len(got.Slices))
	}
	for i := range got.Slices {
		if got.Slices[i].Amount.Int64() != v.Slices[i].Amount {
			t.Fatalf("slice %d amount = %s, want %d", i, got.Slices[i].Amount, v.Slices[i].Amount)
		}
	}
}

// TestWatchtowerAcceptReject reproduces vectors/watchtower-accept-reject.json:
// each note's preimage recomputes to its H, the deduped D-sum aggregate renders
// to 12z63 (n=3), the accept split reproduces per-amount, and a cooked split that
// still sums to reward but redistributes a unit is REJECTED per-amount (A6).
func TestWatchtowerAcceptReject(t *testing.T) {
	var v struct {
		Algorithm string `json:"algorithm"`
		Reward    int64  `json:"reward"`
		Notes     []struct {
			PreimageHex string `json:"preimage_hex"`
			NoteH       string `json:"note_H"`
		} `json:"notes"`
		Aggregate struct {
			N     int    `json:"n"`
			Total string `json:"total"`
		} `json:"aggregate"`
		SplitAccept struct {
			Amounts []int64 `json:"amounts"`
		} `json:"split_accept"`
		SplitReject struct {
			Amounts []int64 `json:"amounts"`
		} `json:"split_reject"`
	}
	loadVector(t, "watchtower-accept-reject.json", &v)

	var hashes []*big.Int
	var hashesBySlice [][]*big.Int
	for _, nt := range v.Notes {
		// Recompute H from the preimage content — never read from a tag.
		h, err := snp01.ProofHash("sha256d", mustHexBytes(t, nt.PreimageHex))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(h); got != nt.NoteH {
			t.Fatalf("recomputed H = %s, want %s", got, nt.NoteH)
		}
		hi := new(big.Int).SetBytes(h)
		hashes = append(hashes, hi)
		hashesBySlice = append(hashesBySlice, []*big.Int{hi})
	}

	// Aggregate total recompute.
	agg := Aggregate{Algorithm: v.Algorithm, N: v.Aggregate.N, Total: v.Aggregate.Total,
		NoteIDs: []string{"n0", "n1", "n2"}}
	if err := agg.VerifyTotal(hashes); err != nil {
		t.Fatalf("aggregate total must verify: %v", err)
	}

	// Accept split reproduces.
	accept := splitFromAmounts(v.Algorithm, v.Reward, v.SplitAccept.Amounts)
	if err := accept.Verify(hashesBySlice); err != nil {
		t.Fatalf("accept split must verify: %v", err)
	}

	// Cooked split (sum == reward, amounts differ) MUST be rejected per-amount.
	reject := splitFromAmounts(v.Algorithm, v.Reward, v.SplitReject.Amounts)
	sum := new(big.Int)
	for _, a := range reject.Slices {
		sum.Add(sum, a.Amount)
	}
	if sum.Int64() != v.Reward {
		t.Fatalf("precondition: cooked split should still sum to reward, got %s", sum)
	}
	if err := reject.Verify(hashesBySlice); err == nil {
		t.Fatal("cooked split (sum==reward, wrong amounts) MUST be rejected (A6)")
	}
}

func splitFromAmounts(alg string, reward int64, amounts []int64) Split {
	s := Split{Algorithm: alg, Reward: big.NewInt(reward)}
	for i, a := range amounts {
		s.Slices = append(s.Slices, Slice{
			Recipient: "m" + string(rune('0'+i)),
			Amount:    big.NewInt(a),
			NoteIDs:   []string{"n" + string(rune('0'+i))},
		})
	}
	return s
}

// TestAccountingPayoutRoundTrip covers the payout statement build/parse and the
// fixed 4-element settle tag.
func TestAccountingPayoutRoundTrip(t *testing.T) {
	p := Payout{
		Payee:  "fc1q0vw9k2m",
		Amount: big.NewInt(990),
		Fee:    big.NewInt(10),
		For:    "slice-ref",
		Settle: Settlement{Txid: "abcd", Confirmed: true, BlockHeight: 843006, BlockHash: "beef"},
	}
	ev, err := p.Event()
	if err != nil {
		t.Fatal(err)
	}
	if acct, _ := AccountingType(ev); acct != AcctPayout {
		t.Fatalf("acct = %q, want payout", acct)
	}
	st := findTag(ev.Tags, "settle")
	if len(st) != 4 {
		t.Fatalf("settle tag must have 4 elements, got %v", st)
	}
	got, err := ParsePayout(ev)
	if err != nil {
		t.Fatal(err)
	}
	if got.Amount.Int64() != 990 || got.Fee.Int64() != 10 || !got.Settle.Confirmed ||
		got.Settle.BlockHeight != 843006 {
		t.Fatalf("payout round-trip mismatch: %+v", got)
	}

	// An unconfirmed settle (empty height) round-trips as not-confirmed.
	p.Settle = Settlement{Txid: "ef01"}
	ev2, _ := p.Event()
	got2, _ := ParsePayout(ev2)
	if got2.Settle.Confirmed {
		t.Fatal("empty-height settle must parse as unconfirmed")
	}
}

// TestAccountingDispatch checks the acct discriminator routing.
func TestAccountingDispatch(t *testing.T) {
	agg, _ := Aggregate{Algorithm: "sha256d", N: 1, Total: "10z00", NoteIDs: []string{"x"}}.Event()
	if _, err := ParseSplit(agg); err == nil {
		t.Fatal("ParseSplit must reject an aggregate event")
	}
	if _, err := ParseAggregate(&nip01.Event{Kind: snp01.KindAccounting, Tags: [][]string{{"acct", "aggregate"}, {"g", "sha256d"}, {"note", "x"}, {"n", "1"}, {"total", "10z00"}}}); err != nil {
		t.Fatalf("ParseAggregate: %v", err)
	}
}
