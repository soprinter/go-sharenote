package snp09

import (
	"context"
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

// FuzzParsePrice: parsing never panics; a parsed header formats to a header that parses to the same offer.
func FuzzParsePrice(f *testing.F) {
	f.Add("g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16")
	f.Add("g=scrypt-aux;z=4z00;epoch=0;until=1;period=1;max=16;size=2048;keyed=1;session=60, g=sha256d-aux;z=1z00;epoch=0;until=1;period=1;max=16;size=2048;keyed=1;session=60")
	f.Add(" ; , ;=;")
	f.Fuzz(func(t *testing.T, h string) {
		o, err := ParsePrice(h)
		if err != nil {
			return
		}
		if err := o.Validate(); err != nil {
			t.Fatalf("parsed offer invalid: %v", err)
		}
		again, err := ParsePrice(o.String())
		if err != nil || again.String() != o.String() {
			t.Fatalf("%q → %q → %v", h, o.String(), err)
		}
	})
}

// FuzzPayment: any Sharenote header value goes through the service checks without panicking, and anything refused
// before check 10 leaves the spent-set untouched.
func FuzzPayment(f *testing.F) {
	f.Add("534e3455010007736861323536640000,zz")
	f.Add("")
	o, _ := ParsePrice("g=sha256d;z=1z00;epoch=7;until=1;period=3600;max=16")
	f.Fuzz(func(t *testing.T, h string) {
		notes := ParsePayment(h)
		for _, n := range notes {
			if n == "" || strings.Trim(n, " \t") != n { // OWS is space and tab only
				t.Fatalf("element %q", n)
			}
		}
		spent := &memSpent{}
		v := &Verifier{Origin: origin, Spent: spent}
		_, err := v.Pay(context.Background(), &o, Window{Epoch: 7, Accepting: true}, &Call{Notes: notes}, time.Unix(0, 0))
		if r, ok := err.(*Refusal); ok && r.Check < 10 && len(spent.m) != 0 {
			t.Fatal("recorded on an early refusal")
		}
	})
}

// FuzzSchedule: End never overflows. For a valid schedule it is exactly E0 + (e+1)·Period, refused with
// ErrEpochRange exactly when that is above MaxNumber; Window and Recover refuse exactly when the epoch is 2^32 or
// more or its until is above MaxNumber, and then change nothing. An invalid schedule is refused everywhere.
func FuzzSchedule(f *testing.F) {
	f.Add(int64(1731000000), int64(3600), uint32(7), int64(1731003600))
	f.Add(int64(1731000000), int64(2592000), uint32(math.MaxUint32), int64(math.MaxInt64))
	f.Add(int64(1<<32-1), int64(1<<21-1), uint32(math.MaxUint32-2), int64(1<<53))
	f.Add(int64(0), int64(1), uint32(math.MaxUint32), int64(1<<32))
	f.Add(int64(0), int64(1<<52), uint32(0), int64(1<<52))
	f.Add(int64(MaxNumber-1), int64(1), uint32(0), int64(MaxNumber))
	f.Add(int64(math.MaxInt64), int64(math.MaxInt64), uint32(math.MaxUint32), int64(math.MinInt64))
	f.Fuzz(func(t *testing.T, e0, period int64, e uint32, unix int64) {
		s := Schedule{E0: e0, Period: period}
		end, err := s.End(e)
		ep := &Epochs{Schedule: s}
		if s.Validate() != nil {
			if !errors.Is(err, ErrEpochSchedule) || s.Until(e) != 0 || s.At(time.Unix(unix, 0)) != 0 {
				t.Fatalf("%+v: invalid schedule yields %d %v", s, end, err)
			}
			if _, err := ep.Window(time.Unix(unix, 0)); !errors.Is(err, ErrEpochSchedule) {
				t.Fatalf("%+v: Window %v", s, err)
			}
			if err := ep.Recover(e); !errors.Is(err, ErrEpochSchedule) {
				t.Fatalf("%+v: Recover %v", s, err)
			}
			return
		}
		limit := big.NewInt(MaxNumber)
		until := func(n *big.Int) *big.Int { // E0 + (n+1)·Period
			u := new(big.Int).Add(n, big.NewInt(1))
			return u.Add(u.Mul(u, big.NewInt(period)), big.NewInt(e0))
		}
		fits := func(n *big.Int) bool { return n.Cmp(big.NewInt(math.MaxUint32)) <= 0 && until(n).Cmp(limit) <= 0 }

		want := until(new(big.Int).SetUint64(uint64(e)))
		if want.Cmp(limit) > 0 {
			if !errors.Is(err, ErrEpochRange) || s.Until(e) != 0 {
				t.Fatalf("%+v: End(%d) = %d %v, want ErrEpochRange (%s)", s, e, end, err, want)
			}
		} else if err != nil || end != want.Uint64() || s.Until(e) != end {
			t.Fatalf("%+v: End(%d) = %d %v, want %s", s, e, end, err, want)
		}

		// Window at unix, from a fresh state.
		n := big.NewInt(0)
		if unix >= e0 {
			n.Quo(new(big.Int).Sub(big.NewInt(unix), big.NewInt(e0)), big.NewInt(period))
		}
		w, err := ep.Window(time.Unix(unix, 0))
		if fits(n) {
			if err != nil || uint64(w.Epoch) != n.Uint64() || w.Until != until(n).Uint64() || !w.Accepting || ep.Highest != w.Epoch {
				t.Fatalf("%+v at %d: Window %+v %v, want epoch %s", s, unix, w, err, n)
			}
		} else if !errors.Is(err, ErrEpochRange) || w != (Window{}) || ep.Highest != 0 {
			t.Fatalf("%+v at %d: Window %+v %v, want ErrEpochRange", s, unix, w, err)
		}

		// Recover(e) on a fresh state.
		ep = &Epochs{Schedule: s}
		floor := new(big.Int).SetUint64(uint64(e) + 2)
		err = ep.Recover(e)
		if fits(floor) {
			if err != nil || uint64(ep.Floor) != floor.Uint64() {
				t.Fatalf("%+v: Recover(%d) %v floor %d", s, e, err, ep.Floor)
			}
		} else if !errors.Is(err, ErrEpochRange) || ep.Floor != 0 {
			t.Fatalf("%+v: Recover(%d) %v floor %d, want ErrEpochRange", s, e, err, ep.Floor)
		}
	})
}
