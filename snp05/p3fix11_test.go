package snp05_test

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp05/snp05test"
)

// withE replaces the receipt's e tags by es.
func withE(es ...[]string) func([][]string) [][]string {
	return func(ts [][]string) [][]string { return append(dropTag(ts, "e"), es...) }
}

// P3F11-3 (P3R11-ATT-03, COR-03, AUD-03): a receipt reads only when its e tags of 2 or more elements are exactly
// one, the request's one e. Attack: the payee's server drops or rewrites the receipt's e so that a rig fetching by
// "#e" (as SNP-08 says) misses a receipt an auditor fetching by "authors" counts, and the two report different
// <paid> on the same relay data. With the rule, such a receipt counts for no reader.
func TestReceiptCopiesTheRequestE(t *testing.T) {
	zr := request(t, issuerSK, pub(payeeSK), 1700000000, single(0, 100))
	base := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005}
	read(t, base)
	read(t, snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005,
		Tags: withE([]string{"e", testOffer, "wss://relay.example.com"}, []string{"e"})})
	other := strings.Repeat("0", 61) + "f01"
	for name, tags := range map[string]func([][]string) [][]string{
		"no e":                     withE(),
		"another offer":            withE([]string{"e", other}),
		"two e, one the request's": withE([]string{"e", testOffer}, []string{"e", other}),
		"the request's twice":      withE([]string{"e", testOffer}, []string{"e", testOffer}),
		"upper case":               withE([]string{"e", strings.ToUpper(testOffer)}),
		"a one-element e only":     withE([]string{"e"}),
	} {
		r := base
		r.Tags = tags
		ev := r.Event()
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A request without e (a hand-built one; PayoutZap always writes it): no receipt, so its payment takes no slot.
	z, err := snp05.ParseZapRequest(&zr)
	if err != nil {
		t.Fatal(err)
	}
	z.Tags = dropTag(z.Tags, "e")
	noE, err := z.Sign(snp05test.SK(issuerSK))
	if err != nil {
		t.Fatal(err)
	}
	if ev := (snp05test.Receipt{Request: noE, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 5}).Event(); func() error {
		_, err := snp05.ReadZapReceipt(&ev)
		return err
	}() == nil {
		t.Error("a request without e read")
	}
	// The rig and the auditor agree: a rewritten-e receipt counts for neither, so the honest later receipt of the same
	// hash (found by "#e") is the one both count.
	l := hours(2)
	bad := base
	bad.Tags = withE()
	badEv := bad.Event()
	if _, err := snp05.ReadZapReceipt(&badEv); err == nil {
		t.Fatal("read")
	}
	late := read(t, snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000015})
	if vs := snp05.JudgePayouts([]snp05.PaidZap{late}, l); vs[0].Err != nil || vs[0].PaidMsat.Int64() != 100 {
		t.Fatalf("%+v", vs[0])
	}
}

// P3F11-6 (P3R11-EXT-01): no receipt reading goes through nmilat's swappable nip57.DecodeBolt11 (the vector side is
// TestReceiptsIgnoreNmilatDecoder in cmd/sharenote-vectors): with a decoder that always fails, the server's receipt
// still reads, and a forged one still does not.
func TestReceiptIgnoresDecodeBolt11(t *testing.T) {
	was := nip57.DecodeBolt11
	t.Cleanup(func() { nip57.DecodeBolt11 = was })
	nip57.DecodeBolt11 = func(string) (*nip57.Invoice, error) { return nil, errors.New("no decoder") }
	zr := request(t, issuerSK, pub(payeeSK), 1700000000, single(0, 100))
	good := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005}
	read(t, good)
	read(t, snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005, Features: []uint16{14, 100}})
	forged := good.Event()
	forged.Sig = strings.Repeat("1", 128)
	short := good
	short.AmountMsat = 99
	shortEv := short.Event()
	for name, ev := range map[string]nip01.Event{"a forged signature": forged, "1 msat short": shortEv} {
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// P3F11-4 (P3R11-UX-01): a payer never pays a payout zap request whose receipt no reader would read; the payout is
// held (payout-unreadable). Attack and mistake alike: a generic NIP-57 tool adding lnurl (as NIP-57 Appendix A says it
// SHOULD), a nonce, a missing or doubled e, a doubled P — paid, the guest's <paid> would never show it and the issuer
// would never pay again. Order and access payments (ParseZapRequest, CheckInvoice) are untouched.
func TestCheckPayoutRequest(t *testing.T) {
	base := request(t, issuerSK, pub(payeeSK), 1700000000, single(0, 100))
	if err := snp05.CheckPayoutRequest(&base); err != nil {
		t.Fatal(err)
	}
	// Both builders write a readable request.
	pz, err := snp05.PayoutZap(pub(payeeSK), testOffer, []snp05.Settles{single(0, 100)}, []string{"wss://relay.example.com"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := snp05.LnGuestZap("guest@ln.example", pub(serverSK), []snp05.LnPeriod{{Offer: testOffer, Start: 0, End: 3600, Msat: big.NewInt(100)}},
		[]string{"wss://relay.example.com"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range []*snp05.ZapRequest{pz, ln} {
		ev, err := z.Sign(snp05test.SK(issuerSK))
		if err != nil {
			t.Fatal(err)
		}
		if err := snp05.CheckPayoutRequest(&ev); err != nil {
			t.Fatalf("%v: %v", ev.Tags, err)
		}
	}
	z, err := snp05.ParseZapRequest(&base)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(edit func([][]string) [][]string) nip01.Event {
		c := *z
		c.Tags = edit(slices.Clone(z.Tags))
		ev, err := c.Sign(snp05test.SK(issuerSK))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	add := func(ts ...[]string) func([][]string) [][]string {
		return func(x [][]string) [][]string { return append(x, ts...) }
	}
	other := strings.Repeat("0", 61) + "f01"
	for name, c := range map[string]struct {
		edit func([][]string) [][]string
		ok   bool
	}{
		"lnurl":           {add([]string{"lnurl", "lnurl1dp68gurn8ghj7"}), false},
		"lnurl, no value": {add([]string{"lnurl"}), false},
		"nonce":           {add([]string{"nonce", "1", "0"}), false},
		"no e":            {func(x [][]string) [][]string { return dropTag(x, "e") }, false},
		"two e":           {add([]string{"e", other}), false},
		"a one-element e": {add([]string{"e"}), false},
		"e upper case": {func(x [][]string) [][]string {
			return append(dropTag(x, "e"), []string{"e", strings.ToUpper(testOffer)})
		}, false},
		"two P":            {add([]string{"P", pub(strangerSK)}, []string{"P", pub(payeeSK)}), false},
		"a P not hex":      {add([]string{"P", "zz"}), false},
		"one P":            {add([]string{"P", pub(strangerSK)}), true},
		"one P upper case": {add([]string{"P", strings.ToUpper(pub(strangerSK))}), true},
		"a one-element P":  {add([]string{"P"}, []string{"P", pub(strangerSK)}), true},
		"an unknown tag":   {add([]string{"k", "1"}), true},
		"the e relay hint": {func(x [][]string) [][]string {
			return append(dropTag(x, "e"), []string{"e", testOffer, "wss://r.example"})
		}, true},
	} {
		ev := signed(c.edit)
		if err := snp05.CheckPayoutRequest(&ev); (err == nil) != c.ok || err != nil && !errors.Is(err, snp05.ErrPayoutUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
		// The payout rule is CheckPayoutInvoice's only: as an order or access payment the request is paid.
		h, _ := snp05.DescriptionHash(&ev)
		srv := &snp05.LNURLPay{MinSendable: big.NewInt(1), MaxSendable: big.NewInt(1 << 40), AllowsNostr: true, NostrPubkey: pub(serverSK)}
		inv := &snp05.Invoice{AmountMsat: big.NewInt(100), DescriptionHash: h, Network: "lnbc", PaymentHash: strings.Repeat("cd", 32)}
		if err := snp05.CheckInvoice(&ev, srv, inv, "lnbc", nil); err != nil {
			t.Errorf("%s: as an order payment: %v", name, err)
		}
		if err := snp05.CheckPayoutInvoice(&ev, srv, inv, "lnbc", nil); (err == nil) != c.ok {
			t.Errorf("%s: as a payout: %v", name, err)
		}
		// What the payer holds, no reader counts: its receipt does not read, or (a one-element or upper-case e) reads
		// and settles nothing at the zap level; what it pays, a reader reads and judges.
		r := snp05test.Receipt{Request: ev, ServerKey: serverSK, PaymentHash: sha256.Sum256([]byte(name)), CreatedAt: 5}
		re := r.Event()
		paid, err := snp05.ReadZapReceipt(&re)
		counts := err == nil && snp05.JudgePayouts([]snp05.PaidZap{paid}, hours(1))[0].Err == nil
		if counts != c.ok {
			t.Errorf("%s: read %v, counts %v, payer %v", name, err, counts, c.ok)
		}
	}
	// payout-unreadable comes before the server and invoice checks, after the request's own reading.
	lnurl := signed(add([]string{"lnurl", "x"}))
	if err := snp05.CheckPayoutInvoice(&lnurl, &snp05.LNURLPay{}, &snp05.Invoice{}, "lnbc", nil); !errors.Is(err, snp05.ErrPayoutUnreadable) {
		t.Fatal(err)
	}
	forged := lnurl
	forged.Sig = strings.Repeat("0", 128)
	if err := snp05.CheckPayoutInvoice(&forged, &snp05.LNURLPay{}, &snp05.Invoice{}, "lnbc", nil); !errors.Is(err, snp05.ErrZapRequest) {
		t.Fatal(err)
	}
}

// P3R11-UX-L01: a bad payee given to PayoutZap is the payee's error, not the offer's.
func TestPayoutZapPayeeError(t *testing.T) {
	if _, err := snp05.PayoutZap("ln:guest@ln.example", testOffer, []snp05.Settles{single(0, 100)}, nil, 1); !errors.Is(err, snp05.ErrPayee) {
		t.Fatal(err)
	}
	if _, err := snp05.PayoutZap(pub(payeeSK), "o", []snp05.Settles{single(0, 100)}, nil, 1); !errors.Is(err, snp05.ErrPayoutOffer) {
		t.Fatal(err)
	}
}
