package snp06

import (
	"errors"
	"math/big"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp05"
)

// N2SF-2 (SNPS-0039): an unpriced service whose price callback answers more than one zap carries. The provider
// refuses it as a price over the cap (ErrAsk): no quote is sent, the order is not held, no open slot is spent. At
// MaxZapMsat the order is quoted and the quote reads back.
func TestProviderRefusesPricePastMaxZap(t *testing.T) {
	v := load(t)
	cfg := config(t, v)
	main := cfg.Services["main"]
	main.Prices = nil // unpriced: no announced cap bounds the price
	cfg.Services["main"] = main
	p, err := NewProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	over := new(big.Int).Add(big.NewInt(snp05.MaxZapMsat), big.NewInt(1))
	for _, ask := range []*big.Int{over, new(big.Int).Lsh(big.NewInt(1), 64)} {
		out, err := p.Receive(&v.Order, 1731000000, func(Decision) (*big.Int, error) { return ask, nil })
		if !errors.Is(err, ErrAsk) || len(out) != 0 {
			t.Fatal(ask, out, err)
		}
		if _, held := p.Get(v.OrderID); held || p.Open() != 0 {
			t.Fatal("a refused price holds the order")
		}
	}
	out, err := p.Receive(&v.Order, 1731000000, func(Decision) (*big.Int, error) { return big.NewInt(snp05.MaxZapMsat), nil })
	if err != nil || len(out) != 1 || out[0].Quote == nil {
		t.Fatal(out, err)
	}
	r, err := out[0].Rumor()
	if err != nil {
		t.Fatal(err)
	}
	if q, err := ParseQuote(&r); err != nil || q.AmountMsat.Int64() != snp05.MaxZapMsat {
		t.Fatal(q, err)
	}
}

// N2SF-2: the Quote builder writes only what ParseQuote reads: an amount nil, 0, negative or past MaxZapMsat is
// refused (ErrQuote).
func TestQuoteRumorBound(t *testing.T) {
	v := load(t)
	for _, a := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), new(big.Int).Add(big.NewInt(snp05.MaxZapMsat), big.NewInt(1))} {
		q := Quote{Provider: v.Provider, CreatedAt: 5, Order: v.OrderID, AmountMsat: a, Expiration: 10}
		if _, err := q.Rumor(); !errors.Is(err, ErrQuote) {
			t.Fatal(a, err)
		}
		if _, err := (Message{Quote: &q}).Rumor(); !errors.Is(err, ErrQuote) {
			t.Fatal("message", a, err)
		}
	}
}
