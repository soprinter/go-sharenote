package snp07_test

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// TestProvenAgainstModel checks Proven against a step-by-step model over random verdict lists: the standing state
// only ever moves by CanMove, a final state never moves, every verdict lands in exactly one of standing / moved /
// refused / ignored / conflict, and a conflict is signed more than ReceiptSlack after the state it refuses.
func TestProvenAgainstModel(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	reasons := []string{"", "", "", snp07.ReasonUntracked, snp07.ReasonNodeRejected, "block-malformed"}
	for n := 0; n < 20000; n++ {
		vs := make([]snp07.Verdict, rng.IntN(8))
		for i := range vs {
			vs[i] = snp07.Verdict{State: snp07v1.State(1 + rng.IntN(6)), Reason: reasons[rng.IntN(len(reasons))], At: uint64(rng.IntN(20)) * 1000}
		}
		p := snp07.Proven(vs)
		// the model
		var cur *snp07.Verdict
		var refused, ignored, conflicts []int
		for i := range vs {
			v := vs[i]
			if snp07.RefusalReason(v.Reason) {
				refused = append(refused, i)
				continue
			}
			switch {
			case cur == nil:
				cur = &vs[i]
			case v.At+snp07.ReceiptSlack < cur.At:
				ignored = append(ignored, i)
			case snp07.CanMove(cur.State, v.State):
				if cur.State != v.State && (cur.State == snp07v1.State_STATE_MATURED || cur.State == snp07v1.State_STATE_ORPHANED ||
					cur.State == snp07v1.State_STATE_REJECTED) {
					t.Fatalf("a final state moved: %v", vs)
				}
				cur = &vs[i]
			case v.At > cur.At+snp07.ReceiptSlack:
				conflicts = append(conflicts, i)
			default:
				ignored = append(ignored, i)
			}
		}
		if cur == nil && len(refused) > 0 {
			cur, refused = &vs[refused[0]], nil
		}
		if (cur != nil) != p.Signed || (cur != nil && (cur.State != p.State || cur.Reason != p.Reason || cur.At != p.At)) {
			t.Fatalf("%v: got %+v, model %+v", vs, p, cur)
		}
		if !slices.Equal(nz(refused), p.Refused) || !slices.Equal(nz(ignored), p.Ignored) || len(conflicts) != len(p.Conflicts) {
			t.Fatalf("%v: got %+v; model refused %v ignored %v conflicts %v", vs, p, refused, ignored, conflicts)
		}
		for k, c := range p.Conflicts {
			if c.Index != conflicts[k] || snp07.CanMove(c.From, c.To) {
				t.Fatalf("%v: conflict %+v", vs, c)
			}
		}
	}
}

func nz(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

// TestCanMoveFinal: rejected, matured and orphaned never move; nothing returns to pending; states outside 1–6 never move.
func TestCanMoveFinal(t *testing.T) {
	for f := snp07v1.State(-1); f <= 7; f++ {
		for to := snp07v1.State(-1); to <= 7; to++ {
			got := snp07.CanMove(f, to)
			if (f < 1 || f > 6 || to < 1 || to > 6) && got {
				t.Fatalf("%d → %d allowed", f, to)
			}
			if f != to && got && (to == snp07v1.State_STATE_PENDING || f == snp07v1.State_STATE_REJECTED ||
				f == snp07v1.State_STATE_MATURED || f == snp07v1.State_STATE_ORPHANED) {
				t.Fatalf("%d → %d allowed", f, to)
			}
		}
	}
}
