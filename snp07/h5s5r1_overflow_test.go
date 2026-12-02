package snp07_test

// H5S5R1-ATT: Go's Proven/VerifyBlockRow add ReceiptSlack in uint64 and wrap near 2^64; js (bigint) and py (int,
// hi clamped) do not — the same input gives a Conflict in Go and an ignored verdict in js/py.

import (
	"math"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

func TestH5S5R1ProvenNoWrap(t *testing.T) {
	m := uint64(math.MaxUint64)
	p := snp07.Proven([]snp07.Verdict{{State: snp07v1.State_STATE_ACCEPTED, At: m - 100}, {State: snp07v1.State_STATE_PENDING, At: m - 2000}})
	if len(p.Conflicts) != 0 || len(p.Ignored) != 1 {
		t.Fatalf("accepted@2^64-101 then pending 1.9 s EARLIER: conflicts %v ignored %v; js/py give ignored [1] (p.At+2000 wraps in Go)", p.Conflicts, p.Ignored)
	}
}
