package snp06

import (
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/internal/race"
)

// P3R3-COR-01 / UX-01 (P3F3-3): the Customer's limit of 0 is a limit no quote meets — never "no limit" — for a priced
// and for an unpriced provider; nil clears it; a negative limit is refused and changes nothing.
func TestCustomerLimitZero(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	priced := termsOf(t, v.Announcement)
	unpriced := priced
	unpriced.Prices = nil
	q := Quote{Provider: v.Provider, CreatedAt: 1731000000, Order: o.ID, AmountMsat: big.NewInt(1000), Expiration: 1731000600}
	r, _ := q.Rumor()
	for name, terms := range map[string]Terms{"priced": priced, "unpriced": unpriced} {
		quote := func(limit *big.Int) error {
			c, err := NewCustomer(&o, terms, &MemoryReceived{}, 60, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.SetLimit(limit); err != nil {
				t.Fatal(err)
			}
			_, err = c.Quote(&r, 1731000000)
			return err
		}
		if err := quote(big.NewInt(0)); !errors.Is(err, ErrOverOwnLimit) {
			t.Errorf("%s, limit 0: %v, want over-own-limit", name, err)
		}
		if err := quote(big.NewInt(1000)); err != nil {
			t.Errorf("%s, limit at the quote: %v", name, err)
		}
		if err := quote(big.NewInt(999)); !errors.Is(err, ErrOverOwnLimit) {
			t.Errorf("%s, 1 msat under the quote: %v", name, err)
		}
		want := error(nil)
		if name == "unpriced" {
			want = ErrUnpriced
		}
		if err := quote(nil); !errors.Is(err, want) && err != want {
			t.Errorf("%s, no limit: %v, want %v", name, err, want)
		}
	}
	c, err := NewCustomer(&o, priced, &MemoryReceived{}, 60, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetLimit(big.NewInt(0)); err != nil || c.Limit() == nil || c.Limit().Sign() != 0 {
		t.Fatal("a limit of 0 is kept", c.Limit(), err)
	}
	if err := c.SetLimit(big.NewInt(-1)); !errors.Is(err, ErrNegativeLimit) || c.Limit() == nil || c.Limit().Sign() != 0 {
		t.Fatal("a negative limit is refused, the limit unchanged", c.Limit(), err)
	}
	if err := c.SetLimit(nil); err != nil || c.Limit() != nil {
		t.Fatal("nil clears it")
	}
	l := big.NewInt(5)
	if err := c.SetLimit(l); err != nil {
		t.Fatal(err)
	}
	l.SetInt64(1 << 40) // the caller's value is copied
	if c.Limit().Int64() != 5 {
		t.Fatal("limit aliased")
	}
}

// P3R3-LAT-02 (P3F3-7): Forget indexes payments by order, so forgetting many refused orders over many payment
// records touches only each order's own records (it was orders × records under the provider's lock).
func TestForgetIndexedByOrder(t *testing.T) {
	const orders, records = 50_000, 20_000
	store := &MemoryProviderStore{}
	for i := range orders {
		if err := store.Save(Entry{ID: fmt.Sprintf("%064x", i), Expiration: 100, Ended: 10, Arrival: int64(i + 1)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range records {
		var h [32]byte
		h[0], h[1], h[2] = byte(i>>16), byte(i>>8), byte(i)
		o := fmt.Sprintf("%064x", orders+i) // unknown orders, refunded: dropped after Until
		if i%2 == 0 {
			o = fmt.Sprintf("%064x", i) // a refused order's, refunded: kept HashKeep after the order is forgotten
		}
		if err := store.SavePayment(PaymentRecord{PaymentHash: h, Order: o, Outcome: PaymentUnknown, AmountMsat: big.NewInt(1),
			HeldMsat: big.NewInt(1), Refunded: true, Until: 50}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := NewProvider(Config{PubKey: fmt.Sprintf("%064x", 1), QuoteTTL: 600, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1_000)
	start := time.Now()
	if err := p.Forget(now); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("Forget: %v", took)
	budget := 500 * time.Millisecond // the whole call, store writes included (~50 ms here); the scan alone was ~10 s
	if race.Enabled {
		budget *= 10
	}
	if took > budget {
		t.Fatalf("Forget over %d orders × %d records took %v", orders, records, took)
	}
	if len(p.orders) != 0 {
		t.Fatal("refused orders kept", len(p.orders))
	}
	if len(p.payments) != records/2 {
		t.Fatalf("records kept %d, want the %d of forgotten orders (HashKeep after forgetting)", len(p.payments), records/2)
	}
	for h, r := range p.payments {
		if r.Until != now+hashKeepSeconds {
			t.Fatal("a forgotten order's record not moved to HashKeep", r.Until)
		}
		if _, ok := p.byOrder[r.Order][h]; !ok {
			t.Fatal("index lost a record")
		}
	}
	if len(p.byOrder) != records/2 {
		t.Fatal("index keeps dropped records", len(p.byOrder))
	}
	// Past HashKeep everything goes, the index with it.
	if err := p.Forget(now + hashKeepSeconds + 1); err != nil {
		t.Fatal(err)
	}
	if len(p.payments) != 0 || len(p.byOrder) != 0 {
		t.Fatal("records left", len(p.payments), len(p.byOrder))
	}
}

// BenchmarkForget: one Forget over 5 000 refused orders and 2 000 payment records.
func BenchmarkForget(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		store := &MemoryProviderStore{}
		for i := range 5_000 {
			_ = store.Save(Entry{ID: fmt.Sprintf("%064x", i), Expiration: 100, Ended: 10})
		}
		for i := range 2_000 {
			var h [32]byte
			h[0], h[1] = byte(i>>8), byte(i)
			_ = store.SavePayment(PaymentRecord{PaymentHash: h, Order: fmt.Sprintf("%064x", i), AmountMsat: big.NewInt(1),
				HeldMsat: big.NewInt(1), Refunded: true})
		}
		p, err := NewProvider(Config{PubKey: fmt.Sprintf("%064x", 1), QuoteTTL: 600, Store: store})
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if err := p.Forget(1_000); err != nil {
			b.Fatal(err)
		}
	}
}
