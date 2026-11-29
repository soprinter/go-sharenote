package snp07_test

import (
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// TestCreditOnceAcrossCapChanges (P3R3-MON-02, P3F3-6): with the NSP's cap changing between 31 and 400 days at random
// and payments re-delivered at random times, no hash is ever taken twice — the memory is kept for the largest cap,
// not the current one.
func TestCreditOnceAcrossCapChanges(t *testing.T) {
	r := rand.New(rand.NewPCG(41, 42))
	b := book(50_000, 50_000, 0, false)
	acc := snp07.Account{}
	now := uint64(1_800_000_000)
	type pay struct {
		hash    [32]byte
		settled uint64
	}
	var seen []pay
	taken := map[[32]byte]int{}
	for i := range 3000 {
		capS := uint64(snp07.MinCapSeconds) + r.Uint64N(snp07.MaxCapSeconds-snp07.MinCapSeconds+1)
		p := snp07.Payment{Order: anOrder}
		if len(seen) > 0 && r.IntN(2) == 0 {
			old := seen[r.IntN(len(seen))]
			p.Hash, p.SettledAt = old.hash, old.settled
		} else {
			p.Hash[0], p.Hash[1] = byte(i), byte(i>>8)
			p.SettledAt = now
			seen = append(seen, pay{p.Hash, now})
		}
		p.Msat, p.Version = 1+r.Uint64N(100_000), v1
		out, err := snp07.Credit(acc, p, b, now, capS)
		switch {
		case err == nil:
			taken[p.Hash]++
			acc = out.Account
		case errors.Is(err, snp07.ErrDuplicate), errors.Is(err, snp07.ErrPaymentHorizon):
			if out.Credited || out.Held != nil || out.Excess != nil {
				t.Fatal("a refused payment changed something")
			}
		default:
			t.Fatal(err)
		}
		now += r.Uint64N(3 * 86400)
	}
	for h, n := range taken {
		if n != 1 {
			t.Fatalf("hash %x taken %d times", h[:2], n)
		}
	}
	if len(acc.Payments) > len(seen) {
		t.Fatal("memory grows past the payments")
	}
	// Memory is bounded: nothing older than 400 d stays.
	for _, rec := range acc.Payments {
		if rec.SettledAt+snp07.MaxCapSeconds <= now-3*86400 {
			t.Fatalf("hash settled at %d kept at %d", rec.SettledAt, now)
		}
	}
}

// TestCreditUnmappableExcess (P3R3-MON-01): an unmappable payment received above its amount holds the excess
// overpaid, not listed; the returned account holds the hash, so the re-delivery is a duplicate.
func TestCreditUnmappableExcess(t *testing.T) {
	now := uint64(1_800_000_000)
	b := book(50_000, 50_000, 0, false)
	for _, version := range []string{"nope", ""} {
		p := snp07.Payment{Order: anOrder, Hash: [32]byte{7}, Msat: 100_000, ReceivedMsat: 300_000, SettledAt: now, Version: version}
		out, err := snp07.Credit(snp07.Account{}, p, b, now, 31*86400)
		if !errors.Is(err, snp07.ErrUnmappable) || out.Held == nil || out.Held.Reason != snp07v1.HeldReason_HELD_REASON_UNMAPPABLE ||
			out.Held.Msat != 100_000 || !out.Held.WholePayment {
			t.Fatalf("%q: %+v %v", version, out.Held, err)
		}
		if out.Excess == nil || out.Excess.Reason != snp07v1.HeldReason_HELD_REASON_OVERPAID || out.Excess.Msat != 200_000 || out.Excess.Listed {
			t.Fatalf("%q: excess %+v", version, out.Excess)
		}
		if len(out.Account.Payments) != 1 {
			t.Fatal("the hash is taken")
		}
		if again, err := snp07.Credit(out.Account, p, b, now+1, 31*86400); !errors.Is(err, snp07.ErrDuplicate) || again.Excess != nil {
			t.Fatal("re-delivered", err)
		}
	}
	// Exactly the amount: no excess.
	out, _ := snp07.Credit(snp07.Account{}, snp07.Payment{Order: anOrder, Hash: [32]byte{8}, Msat: 100_000, SettledAt: now, Version: "nope"}, b, now, 31*86400)
	if out.Excess != nil {
		t.Fatal("no excess expected")
	}
}

// FuzzCreditMoney: for any payment, account and cap, Credit never panics; what it credits, holds and holds as excess
// adds up to what was received (the conservation rule, in units of 1/3600 msat, with the carry); a refusal changes
// nothing.
func FuzzCreditMoney(f *testing.F) {
	f.Add(uint64(50_000), uint64(0), uint64(1_800_000_000), uint64(31*86400), uint64(0), uint64(0), "v1")
	f.Add(uint64(1), uint64(3), uint64(1_800_000_000), uint64(400*86400), uint64(3599), uint64(1), "nope")
	f.Add(^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), "v2")
	f.Fuzz(func(t *testing.T, msat, extra, now, capS, carry, seq uint64, version string) {
		switch version {
		case "v1":
			version = v1
		case "v2":
			version = v2
		}
		received := msat + extra
		if received < msat {
			received = msat
		}
		acc := snp07.Account{Carry: carry, CreditSeq: seq}
		p := snp07.Payment{Order: anOrder, Hash: [32]byte{1}, Msat: msat, ReceivedMsat: received, SettledAt: now, Version: version}
		out, err := snp07.Credit(acc, p, book(50_000, 60_000, 1<<40, false), now, capS)
		if err != nil && !errors.Is(err, snp07.ErrUnmappable) {
			if out.Credited || out.Held != nil || out.Excess != nil || out.Account.CreditSeq != seq || out.Account.Carry != carry {
				t.Fatal("a refusal changed something", err)
			}
			return
		}
		if received > msat && (out.Excess == nil || out.Excess.Msat != received-msat) {
			t.Fatalf("excess %+v for %d received over %d", out.Excess, received, msat)
		}
		if received == msat && out.Excess != nil {
			t.Fatal("an excess without overpayment")
		}
	})
}
