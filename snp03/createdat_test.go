package snp03

import (
	"errors"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// JS-1: an event whose created_at is above 2^53 − 1 is refused by every parser (created-at-range); 2^53 − 1 is fine.
func TestCreatedAtRange(t *testing.T) {
	v := load(t)
	at := func(ev nip01.Event, key uint64, c uint64) nip01.Event {
		ev.CreatedAt = c
		if err := ev.Sign(sk(key)); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	nsp := sampleNSPEvent(t, 1)
	parse := map[string]func(c uint64) error{
		"nsp":      func(c uint64) error { e := at(nsp, nspSK, c); _, err := ParseNSP(&e); return err },
		"provider": func(c uint64) error { e := at(v.Provider, provSK, c); _, err := ParseProvider(&e); return err },
		"pay":      func(c uint64) error { e := at(v.Pay, aliceSK, c); _, err := ParsePay(&e); return err },
		"withdrawal": func(c uint64) error {
			e := at(nip01.Event{Kind: KindDeletion, Tags: [][]string{{"a", AddressOf(&nsp).String()}}}, nspSK, c)
			_, err := ParseWithdrawal(&e)
			return err
		},
	}
	for name, p := range parse {
		if err := p(1 << 53); !errors.Is(err, ErrCreatedAt) {
			t.Errorf("%s at 2^53: %v", name, err)
		}
		if err := p(1<<53 - 1); err != nil {
			t.Errorf("%s at 2^53 - 1: %v", name, err)
		}
	}
	// A version past the bound is no version: it cannot replace a valid one.
	late := at(nsp, nspSK, 1<<53)
	if IsVersion(&late, AddressOf(&nsp)) {
		t.Fatal("a version past 2^53 - 1")
	}
}
