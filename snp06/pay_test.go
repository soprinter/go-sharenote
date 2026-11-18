package snp06

import (
	"crypto/sha256"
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
	return ev, &snp05.Settled{PaymentHash: sha256.Sum256([]byte(ev.ID)), AmountMsat: new(big.Int).Set(z.AmountMsat), DescriptionHash: h}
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
	// Naming no order, or two.
	for name, tags := range map[string][][]string{"no e": nil, "two e": {{"e", q.Order}, {"e", q.Order}}} {
		bad := *z
		bad.Tags = tags
		ev, s := signZap(t, &bad, payerSK)
		if _, o, _ := p.Payment(&ev, s, 1731000100); o != PaymentNone {
			t.Errorf("%s: %v", name, o)
		}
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
	if len(e.Held) != 1 || e.Held[0].Outcome != PaymentAmount || e.Held[0].PaymentHash != ws.PaymentHash || !e.Paid {
		t.Fatal(e.Held)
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
	e, _ = p2.Get(q.Order)
	if len(e.Held) != 2 || e.Held[1].Outcome != PaymentSecond {
		t.Fatal(e.Held)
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
	if err := p.Refunded(q.Order); err != nil {
		t.Fatal(err)
	}
	if err := p.Forget(far); err != nil {
		t.Fatal(err)
	}
	if _, held := p.Get(q.Order); held {
		t.Fatal("kept after the refund")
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
	if e, _ := p.Get(q.Order); e.Paid || len(e.Held) != 1 {
		t.Fatal(e)
	}
	// The order then ends unpaid; the held payment survives it.
	if out, _ := p.Unpaid(q.Order, 1731000700); len(out) != 1 || out[0].Status.Reason != ReasonUnpaid {
		t.Fatal(out)
	}
	if e, _ := p.Get(q.Order); len(e.Held) != 1 {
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
