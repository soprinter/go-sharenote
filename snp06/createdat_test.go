package snp06

import (
	"errors"
	"math/big"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// JS-1: a rumor whose created_at is above 2^53 − 1 is refused (created-at-range); an order is dropped unanswered.
func TestCreatedAtRange(t *testing.T) {
	v := load(t)
	late := v.Order
	late.CreatedAt = 1 << 53
	late.ID = evt.ID(&late)
	if _, err := ParseOrder(&late); !errors.Is(err, ErrCreatedAt) {
		t.Fatal(err)
	}
	cfg := config(t, v)
	if d := Decide(&cfg, false, &late, 1731000000, 0); d.Action != Drop {
		t.Fatal(d.Action)
	}
	q, _ := (&Quote{Provider: v.Provider, CreatedAt: 1 << 53, Order: v.OrderID, AmountMsat: bigOne(), Expiration: 10}).Rumor()
	if _, err := ParseQuote(&q); !errors.Is(err, ErrCreatedAt) {
		t.Fatal(err)
	}
	s := (&Status{Provider: v.Provider, CreatedAt: 1 << 53, Order: v.OrderID, State: Queued}).Rumor()
	if _, err := ParseStatus(&s); !errors.Is(err, ErrCreatedAt) {
		t.Fatal(err)
	}
	s = (&Status{Provider: v.Provider, CreatedAt: 1<<53 - 1, Order: v.OrderID, State: Queued}).Rumor()
	if _, err := ParseStatus(&s); err != nil {
		t.Fatal(err)
	}
}

func bigOne() *big.Int { return big.NewInt(1000) }
