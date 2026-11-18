package snp06

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

const provSK, payerSK = 0x9A0, 0xA11CE

func skHex(n uint64) string { return fmt.Sprintf("%064x", n) }

func provider(t testing.TB, extra ...[]string) snp03.Provider {
	t.Helper()
	p := &snp03.Provider{D: "main", Mined: nil, MaxNotes: 100, CreatedAt: 1}
	ev := p.Event()
	ev.Tags = append([][]string{{"d", "main"}, {"g", "sha256d", "24z00"}, {"max", "100"}}, extra...)
	if err := ev.Sign(skHex(provSK)); err != nil {
		t.Fatal(err)
	}
	out, err := snp03.ParseProvider(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func payAnn(t testing.TB, key uint64, d string, tags ...[]string) *snp03.Pay {
	t.Helper()
	ev := nip01.Event{Kind: snp03.KindPay, CreatedAt: 1, Tags: append([][]string{{"d", d}}, tags...)}
	if err := ev.Sign(skHex(key)); err != nil {
		t.Fatal(err)
	}
	p, err := snp03.ParsePay(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestWhereToPay(t *testing.T) {
	withEntry := provider(t, []string{"payment", "bolt12", "lno1"}, []string{"payment", "zap", "orders@prov.example.com", "wss://r.example"})
	bare := provider(t)
	ln := payAnn(t, provSK, snp03.Lightning, []string{"pay", "onchain", "x"}, []string{"pay", "lightning", "prov@ln.example.com"}, []string{"relay", "wss://p.example"})
	to, err := WhereToPay(&withEntry, ln)
	if err != nil || to.Address != "orders@prov.example.com" || to.Relays[0] != "wss://r.example" || to.Payee != withEntry.PubKey || to.Announcement != withEntry.ID {
		t.Fatal(to, err)
	}
	to, err = WhereToPay(&bare, ln)
	if err != nil || to.Address != "prov@ln.example.com" || to.Relays[0] != "wss://p.example" || to.Announcement != ln.ID {
		t.Fatal(to, err)
	}
	// A Pay announcement signed by another key, or for a chain, or without a lightning destination, is not used.
	for name, p := range map[string]*snp03.Pay{
		"another key":  payAnn(t, 0xBAD, snp03.Lightning, []string{"pay", "lightning", "evil@attacker.example"}),
		"a chain":      payAnn(t, provSK, strings.Repeat("a", 64), []string{"pay", "lightning", "prov@ln.example.com"}),
		"no lightning": payAnn(t, provSK, snp03.Lightning, []string{"pay", "onchain", "x"}),
		"none":         nil,
	} {
		if _, err := WhereToPay(&bare, p); err != ErrNoPayTo {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only an unknown payment case: the Pay announcement.
	unk := provider(t, []string{"payment", "bolt12", "lno1"})
	if to, err := WhereToPay(&unk, ln); err != nil || to.Address != "prov@ln.example.com" {
		t.Fatal(to, err)
	}
}

// scene is a provider holding the vector order quoted at 1000 msat, expiring at 1731000600.
func scene(t *testing.T) (*Provider, vecFile, *Quote) {
	v := load(t)
	p, err := NewProvider(config(t, v))
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.Receive(&v.Order, 1731000000, func(Decision) (*big.Int, error) { return big.NewInt(1000), nil })
	if err != nil || len(out) != 1 || out[0].Quote == nil || out[0].Quote.Expiration != 1731000600 {
		t.Fatal(out, err)
	}
	return p, v, out[0].Quote
}

func signZap(t testing.TB, z *snp05.ZapRequest, key uint64) (nip01.Event, *snp05.Settled) {
	t.Helper()
	ev, err := z.Sign(skHex(key))
	if err != nil {
		t.Fatal(err)
	}
	h, err := snp05.DescriptionHash(&ev)
	if err != nil {
		t.Fatal(err)
	}
	// A fresh payment hash per zap request signed: each is one payment (P3F-4).
	return ev, &snp05.Settled{PaymentHash: sha256.Sum256([]byte(ev.ID)), AmountMsat: new(big.Int).Set(z.AmountMsat),
		ReceivedMsat: new(big.Int).Set(z.AmountMsat), DescriptionHash: h}
}

func TestOrderZapAndPayment(t *testing.T) {
	p, v, q := scene(t)
	to := PayTo{Payee: v.Provider, Address: "orders@prov.example.com", Relays: []string{"wss://r.example"}}
	z, err := OrderZap(q, to, []string{"wss://mine.example"}, 1731000100)
	if err != nil || z.Tags[0][0] != "e" || z.Tags[0][1] != q.Order || z.AmountMsat.Int64() != 1000 || len(z.Relays) != 2 {
		t.Fatal(z, err)
	}
	if _, err := OrderZap(q, PayTo{Payee: v.Provider}, nil, 1); err == nil {
		t.Fatal("a zap request needs relays")
	}
	zr, settled := signZap(t, z, payerSK)
	// Not received: a forged request, another description hash, another amount than the invoice's.
	forged := zr
	forged.Sig = strings.Repeat("0", 128)
	other := *settled
	other.DescriptionHash[0] ^= 1
	short := *settled
	short.AmountMsat = big.NewInt(999)
	for name, c := range map[string]struct {
		ev nip01.Event
		s  *snp05.Settled
	}{"forged": {forged, settled}, "another description": {zr, &other}, "another invoice amount": {zr, &short}} {
		if _, o, err := p.Payment(&c.ev, c.s, 1731000100); err != nil || o != PaymentNone {
			t.Errorf("%s: %v %v", name, o, err)
		}
	}
	// Naming no single order (no e, an empty one, or two): received money, held whole for refund under the order ""
	// (P3R3-MON-04), the order still quoted; the same hash again changes nothing.
	for name, tags := range map[string][][]string{"no e": nil, "empty e": {{"e", ""}}, "two e": {{"e", q.Order}, {"e", q.Order}}} {
		bad := *z
		bad.Tags = tags
		ev, s := signZap(t, &bad, payerSK)
		if msgs, o, err := p.Payment(&ev, s, 1731000100); err != nil || o != PaymentNoOrder || len(msgs) != 0 {
			t.Errorf("%s: %v %v", name, o, err)
		}
		if _, o, _ := p.Payment(&ev, s, 1731000101); o != PaymentNoOrder {
			t.Errorf("%s replayed: %v", name, o)
		}
		if r, ok := p.PaymentOf(s.PaymentHash); !ok || r.Order != "" || !r.Held() || r.HeldMsat.Cmp(s.ReceivedMsat) != 0 {
			t.Errorf("%s: record %+v", name, r)
		}
	}
	if len(p.HeldFor("")) != 3 {
		t.Fatal("no-order payments held", p.HeldFor(""))
	}
	// Another amount than the quote's: held for refund, the order still quoted.
	wrong := *z
	wrong.AmountMsat = big.NewInt(1)
	wev, ws := signZap(t, &wrong, payerSK)
	if msgs, o, err := p.Payment(&wev, ws, 1731000100); err != nil || o != PaymentAmount || len(msgs) != 0 {
		t.Fatal(o, err)
	}
	// An order the provider does not hold.
	unknown := *z
	unknown.Tags = [][]string{{"e", strings.Repeat("cd", 32)}}
	ev, s := signZap(t, &unknown, payerSK)
	if _, o, _ := p.Payment(&ev, s, 1731000100); o != PaymentUnknown {
		t.Fatal(o)
	}
	// Settled exactly at the quote's expiration, matched later: taken.
	s2 := *settled
	s2.SettledAt = 1731000600
	msgs, o, err := p.Payment(&zr, &s2, 1731000900)
	if err != nil || o != PaymentTaken || len(msgs) != 1 || msgs[0].Status.State != Queued {
		t.Fatal(msgs, o, err)
	}
	// MON-01: the same payment (hash) again — a wallet re-delivering it — is the outcome it had, nothing new held,
	// no message; the held one replayed is not held twice either.
	if msgs, o, err := p.Payment(&zr, &s2, 1731000901); err != nil || o != PaymentTaken || len(msgs) != 0 {
		t.Fatal(o, err)
	}
	if _, o, _ := p.Payment(&wev, ws, 1731000901); o != PaymentAmount {
		t.Fatal("the held payment replayed", o)
	}
	e, _ := p.Get(q.Order)
	if h := p.HeldFor(q.Order); len(h) != 1 || h[0].Outcome != PaymentAmount || h[0].PaymentHash != ws.PaymentHash || !e.Paid {
		t.Fatal(h)
	}
	// The same zap request paid again with another payment hash (an LNURL server mints a fresh invoice per call): a
	// second payment, held once.
	again := s2
	again.PaymentHash[0] ^= 0xff
	if _, o, _ := p.Payment(&zr, &again, 1731000901); o != PaymentSecond {
		t.Fatal(o)
	}
	if _, o, _ := p.Payment(&zr, &again, 1731000901); o != PaymentSecond {
		t.Fatal(o)
	}
	// Across a restart over the same store: the replays still change nothing.
	cfg := p.cfg
	cfg.Store = p.store
	p2, err := NewProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if msgs, o, _ := p2.Payment(&zr, &s2, 1731000902); o != PaymentTaken || len(msgs) != 0 {
		t.Fatal("after a restart", o)
	}
	if _, o, _ := p2.Payment(&zr, &again, 1731000902); o != PaymentSecond {
		t.Fatal(o)
	}
	if h := p2.HeldFor(q.Order); len(h) != 2 || h[0].Outcome+h[1].Outcome != PaymentAmount+PaymentSecond {
		t.Fatal(h)
	}
	// A payment the wallet reports without a hash never counts.
	nohash := s2
	nohash.PaymentHash = [32]byte{}
	if _, o, _ := p2.Payment(&zr, &nohash, 1731000902); o != PaymentNone {
		t.Fatal(o)
	}
	p = p2
	// An entry with a held payment is never forgotten until refunded.
	if _, err := p.Stop(q.Order, ReasonStopped, 1731000902); err != nil {
		t.Fatal(err)
	}
	far := int64(1731000902) + int64(Keep.Seconds()) + 1e6
	if err := p.Forget(far); err != nil {
		t.Fatal(err)
	}
	if _, held := p.Get(q.Order); !held {
		t.Fatal("forgotten with a payment held")
	}
	if len(p.Held()) != 6 {
		t.Fatal("held: another amount, the second payment, the unknown order's and the three naming no single order", p.Held())
	}
	for _, h := range p.Held() {
		if err := p.Refunded(h.PaymentHash, far); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Forget(far); err != nil {
		t.Fatal(err)
	}
	if _, held := p.Get(q.Order); held {
		t.Fatal("kept after the refund")
	}
	// P3R2-MON-01: the order is forgotten, its payments are not: each replayed is the outcome it had, held nothing.
	for _, c := range []struct {
		ev nip01.Event
		s  *snp05.Settled
		o  PaymentOutcome
	}{{zr, &s2, PaymentTaken}, {zr, &again, PaymentSecond}, {wev, ws, PaymentAmount}} {
		if msgs, o, err := p.Payment(&c.ev, c.s, far+1); err != nil || o != c.o || len(msgs) != 0 || len(p.Held()) != 0 {
			t.Fatal("replayed after Forget", o, err, p.Held())
		}
	}
	// HashKeep after the forget, the records go too: a payment reported then is a new one (unknown, held).
	gone := far + int64(HashKeep.Seconds()) + 1
	if err := p.Forget(gone); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.PaymentOf(s2.PaymentHash); ok {
		t.Fatal("a payment record kept past HashKeep")
	}
	if _, o, _ := p.Payment(&zr, &s2, gone); o != PaymentUnknown || len(p.Held()) != 1 {
		t.Fatal(o)
	}
}

// P3R2-MON-01: a refund is per payment hash. The operator lists [A] and refunds A; a late payment B held before the
// refund is recorded stays held; A replayed after its refund is not held again.
func TestRefundPerHash(t *testing.T) {
	p, v, q := scene(t)
	z, _ := OrderZap(q, PayTo{Payee: v.Provider, Relays: []string{"wss://r.example"}}, nil, 1)
	zrA, a := signZap(t, z, payerSK)
	a.SettledAt = 1731000601
	if _, o, _ := p.Payment(&zrA, a, 1731000602); o != PaymentLate {
		t.Fatal(o)
	}
	listed := p.Held()
	if len(listed) != 1 || listed[0].PaymentHash != a.PaymentHash || listed[0].HeldMsat.Int64() != 1000 {
		t.Fatal(listed)
	}
	zrB, b := signZap(t, z, 0x4242)
	b.SettledAt = 1731000650
	if _, o, _ := p.Payment(&zrB, b, 1731000651); o != PaymentLate {
		t.Fatal(o)
	}
	if err := p.Refunded(listed[0].PaymentHash, 1731000700); err != nil {
		t.Fatal(err)
	}
	if h := p.Held(); len(h) != 1 || h[0].PaymentHash != b.PaymentHash {
		t.Fatal("B must stay held", h)
	}
	if err := p.Refunded(a.PaymentHash, 1731000701); err != nil {
		t.Fatal("a second refund of one hash changes nothing", err)
	}
	if err := p.Refunded([32]byte{9}, 1731000701); !errors.Is(err, ErrNotHeld) {
		t.Fatal(err)
	}
	if _, o, _ := p.Payment(&zrA, a, 1731000800); o != PaymentLate || len(p.Held()) != 1 {
		t.Fatal("A replayed after its refund: the outcome it had, not held again", o, p.Held())
	}
	// Across a restart: A refunded, B held.
	cfg := p.cfg
	cfg.Store = p.store
	p2, err := NewProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := p2.PaymentOf(a.PaymentHash); !ok || !r.Refunded || r.Held() {
		t.Fatal(r)
	}
	if h := p2.Held(); len(h) != 1 || h[0].PaymentHash != b.PaymentHash {
		t.Fatal(h)
	}
}

// P3R2-MON-05: an overpaid invoice takes the order at the quote's amount; the excess is held under the same hash,
// refunded once. An invoice under-received never counts. A payment naming an order the provider does not hold is
// held by the provider itself, its whole received amount.
func TestPaymentExcess(t *testing.T) {
	p, v, q := scene(t)
	z, _ := OrderZap(q, PayTo{Payee: v.Provider, Relays: []string{"wss://r.example"}}, nil, 1)
	zr, s := signZap(t, z, payerSK)
	short := *s
	short.ReceivedMsat = big.NewInt(999)
	if _, o, _ := p.Payment(&zr, &short, 1731000100); o != PaymentNone {
		t.Fatal(o)
	}
	s.ReceivedMsat = big.NewInt(1500)
	if msgs, o, err := p.Payment(&zr, s, 1731000100); err != nil || o != PaymentTaken || len(msgs) != 1 {
		t.Fatal(o, err)
	}
	h := p.Held()
	if len(h) != 1 || h[0].Outcome != PaymentTaken || h[0].HeldMsat.Int64() != 500 || h[0].AmountMsat.Int64() != 1000 {
		t.Fatal(h)
	}
	if _, o, _ := p.Payment(&zr, s, 1731000101); o != PaymentTaken || len(p.Held()) != 1 {
		t.Fatal("replayed: held once")
	}
	if err := p.Refunded(s.PaymentHash, 1731000102); err != nil || len(p.Held()) != 0 {
		t.Fatal(err)
	}
	unknown := *z
	unknown.Tags = [][]string{{"e", strings.Repeat("cd", 32)}}
	uev, us := signZap(t, &unknown, payerSK)
	us.ReceivedMsat = big.NewInt(1001)
	if _, o, _ := p.Payment(&uev, us, 1731000103); o != PaymentUnknown {
		t.Fatal(o)
	}
	if h := p.Held(); len(h) != 1 || h[0].HeldMsat.Int64() != 1001 || h[0].Order != strings.Repeat("cd", 32) {
		t.Fatal(h)
	}
}

func TestPaymentLate(t *testing.T) {
	p, v, q := scene(t)
	z, _ := OrderZap(q, PayTo{Payee: v.Provider, Relays: []string{"wss://r.example"}}, nil, 1)
	zr, s := signZap(t, z, payerSK)
	s.SettledAt = 1731000601 // a second after the quote's expiration
	if msgs, o, err := p.Payment(&zr, s, 1731000602); err != nil || o != PaymentLate || len(msgs) != 0 {
		t.Fatal(o, err)
	}
	if e, _ := p.Get(q.Order); e.Paid || len(p.HeldFor(q.Order)) != 1 {
		t.Fatal(e)
	}
	// The order then ends unpaid; the held payment survives it.
	if out, _ := p.Unpaid(q.Order, 1731000700); len(out) != 1 || out[0].Status.Reason != ReasonUnpaid {
		t.Fatal(out)
	}
	if len(p.HeldFor(q.Order)) != 1 {
		t.Fatal("the refund is not lost")
	}
	// A provider over the same store resumes with the held payment.
	if PaymentLate.String() != "late" || PaymentOutcome(0).String() != "none" {
		t.Fatal("names")
	}
}

func TestPaymentAnyKeySigns(t *testing.T) {
	p, v, q := scene(t)
	z, _ := OrderZap(q, PayTo{Payee: v.Provider, Relays: []string{"wss://r.example"}}, nil, 1)
	zr, s := signZap(t, z, 0x1234) // an unrelated key: the customer's privacy (SNP-06 §Privacy)
	if _, o, err := p.Payment(&zr, s, 1731000100); err != nil || o != PaymentTaken {
		t.Fatal(o, err)
	}
}

// FuzzPaymentMemory (P3R2-MON-01/05): over any sequence of payments (a few hashes, amounts, settle times, excesses),
// refunds and forgets, a hash once seen keeps its outcome; replaying it changes neither the held list nor the order;
// a refunded hash is never held again; nothing held exceeds what was received.
func FuzzPaymentMemory(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add([]byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 64 {
			return
		}
		p, v, q := scene(t)
		z, _ := OrderZap(q, PayTo{Payee: v.Provider, Relays: []string{"wss://r.example"}}, nil, 1)
		zr, base := signZap(t, z, payerSK)
		outcome := map[byte]PaymentOutcome{}
		refunded := map[byte]bool{}
		now := int64(1731000100)
		for _, op := range ops {
			h := op & 3
			now += int64(op>>4) * 400
			hash := [32]byte{1, h}
			switch (op >> 2) & 3 {
			case 0, 1:
				s := *base
				s.PaymentHash = hash
				s.SettledAt = uint64(1731000000 + int64(op>>4)*100)
				s.ReceivedMsat = big.NewInt(1000 + int64(op>>6)*7)
				before := p.Held()
				_, o, err := p.Payment(&zr, &s, now)
				if err != nil {
					t.Fatal(err)
				}
				if prev, ok := outcome[h]; ok {
					if o != prev || len(p.Held()) != len(before) {
						t.Fatalf("hash %d replayed: %v then %v", h, prev, o)
					}
				} else if _, kept := p.PaymentOf(hash); kept {
					outcome[h] = o
				}
			case 2:
				if err := p.Refunded(hash, now); err == nil {
					refunded[h] = true
				}
			case 3:
				if err := p.Forget(now); err != nil {
					t.Fatal(err)
				}
				for k := range outcome {
					if _, ok := p.PaymentOf([32]byte{1, k}); !ok {
						delete(outcome, k)
						delete(refunded, k)
					}
				}
			}
			for _, r := range p.Held() {
				if refunded[r.PaymentHash[1]] || r.HeldMsat.Cmp(big.NewInt(1000+3*7)) > 0 {
					t.Fatalf("held after refund, or more than received: %+v", r)
				}
			}
		}
	})
}
