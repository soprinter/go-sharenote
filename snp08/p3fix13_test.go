package snp08

import (
	"errors"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// P3R13-COR-02, UX-L03: the report builder has one list of bounds, the reader's: Check writes the report and reads it
// back, and Rumors reads back every part it wrote (created_at included). A queue or a workers count past 2^53 − 1, a
// created_at past it, an unknown flag (a tag the reader would skip) is the builder's error, never a report a reader
// refuses or reads with a tag dropped.
func TestReportBuilderReadsBack(t *testing.T) {
	owner := sampleReport(rand.New(rand.NewPCG(3, 4)), ScopeOwner)
	owner.Queue = evt.MaxNumber
	if _, err := owner.Rumors(bob, 1, 0); err != nil {
		t.Fatal("a queue of 2^53 - 1 is written", err)
	}
	owner.Queue = evt.MaxNumber + 1
	if _, err := owner.Rumors(bob, 1, 0); !errors.Is(err, ErrReport) {
		t.Fatal("a queue of 2^53 is the builder's error", err)
	}
	if err := owner.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("Check: a queue of 2^53", err)
	}
	owner.Queue = 1
	if _, err := owner.Rumors(bob, evt.MaxNumber+1, 0); !errors.Is(err, ErrReport) {
		t.Fatal("a created_at past 2^53 - 1 is the builder's error", err)
	}
	guest := sampleReport(rand.New(rand.NewPCG(5, 6)), ScopeGuest)
	if len(guest.Balances) == 0 {
		t.Fatal("sample guest has a balance")
	}
	guest.Balances[0].Flags = []Flag{"frozen"}
	if _, err := guest.Rumors(bob, 1, 0); !errors.Is(err, ErrReport) {
		t.Fatal("a flag no reader knows (its tag would be skipped)", err)
	}
	guest = sampleReport(rand.New(rand.NewPCG(5, 6)), ScopeGuest)
	guest.Count = MaxGuestWorkers + 1
	if err := guest.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("a guest's workers count past 256", err)
	}
	guest = sampleReport(rand.New(rand.NewPCG(5, 6)), ScopeGuest)
	guest.Balances[0].Earned = new(big.Int).Exp(big.NewInt(10), big.NewInt(40), nil)
	guest.Balances[0].Paid, guest.Balances[0].Unpaid = new(big.Int), guest.Balances[0].Earned
	if err := guest.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("a balance of 41 digits", err)
	}
}

// FuzzReportBuilderReadsBack: whatever report Rumors writes (split or not), every part reads back by ParseReport for
// its scope with no tag skipped; Check and Rumors agree on what they refuse.
func FuzzReportBuilderReadsBack(f *testing.F) {
	f.Add(uint64(1), uint64(2), int64(0), 0, uint8(0))
	f.Add(uint64(7), uint64(9), int64(evt.MaxNumber), 400, uint8(1))
	f.Fuzz(func(t *testing.T, a, b uint64, queue int64, maxBytes int, scope uint8) {
		sc := []Scope{ScopeOwner, ScopeGuest}[scope%2]
		rp := sampleReport(rand.New(rand.NewPCG(a, b)), sc)
		if sc == ScopeOwner {
			rp.Queue = int(queue)
		}
		if maxBytes < 0 || maxBytes > 1<<16 {
			return
		}
		out, err := rp.Rumors(bob, 1, maxBytes)
		cp := rp
		cp.Count = len(cp.Workers)
		if cerr := cp.Check(); (cerr == nil) != (err == nil || errors.Is(err, ErrReportItemSize)) {
			t.Fatalf("Check %v, Rumors %v", cerr, err)
		}
		for i := range out {
			got, perr := ParseReport(&out[i], sc)
			if perr != nil || len(got.Skipped) > 0 {
				t.Fatalf("part %d: %v %v", i, perr, got.Skipped)
			}
		}
	})
}
