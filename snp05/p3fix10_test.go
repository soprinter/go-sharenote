package snp05_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp05/snp05test"
)

// P3F10-2: the bolt11 grammar of SNP-05 §Settling and each boundary; the grammar is the only bolt11 reading
// (P3F11-6).

var ph = sha256.Sum256([]byte("payout 0"))

func pField() snp05test.Field { return snp05test.HashField(1, ph) }

func raw(hrp string, fields ...snp05test.Field) string { return snp05test.Raw(hrp, fields, nil, false) }

func TestReadBolt11Grammar(t *testing.T) {
	pf := pField()
	hf := snp05test.HashField(23, sha256.Sum256([]byte("d")))
	pad := snp05test.Field{Type: 1, Data: append([]byte{}, pf.Data...)}
	pad.Data[51] |= 1
	ones := make([]byte, 104)
	for i := range ones {
		ones[i] = 31
	}
	tail := func(extra ...byte) string {
		w := append(append(snp05test.Timestamp(), snp05test.FieldWords(pf)...), extra...)
		return snp05test.Encode("lnbc1n", append(w, make([]byte, 104)...), false)
	}
	for _, c := range []struct {
		name, bolt11 string
		amount       string // "" no amount; "-" not read
	}{
		{"p and h", raw("lnbc1n", pf, hf), "100"},
		{"p alone", raw("lnbc1n", pf), "100"},
		{"a signature no key made", snp05test.Raw("lnbc1n", []snp05test.Field{pf}, ones, false), "100"},
		{"an x of 13 words", raw("lnbc1n", pf, snp05test.Field{Type: 6, Data: make([]byte, 13)}), "100"},
		{"an unknown field", raw("lnbc1n", snp05test.Field{Type: 31, Data: []byte{1}}, pf), "100"},
		{"1000p", raw("lnbc1000p", pf), "100"},
		{"leading zeros (P3F11-1)", raw("lnbc001n", pf), "-"},
		{"4400 leading zeros (P3F11-1)", raw("lnbc"+strings.Repeat("0", 4400)+"1n", pf), "-"},
		{"4400 digits (P3F11-1)", raw("lnbc1"+strings.Repeat("0", 4399)+"n", pf), "-"},
		{"19 digits at the bound", raw("lnbc9223372036854775800p", pf), "922337203685477580"},
		{"1u", raw("lnbc1u", pf), "100000"},
		{"1m", raw("lnbc1m", pf), "100000000"},
		{"whole units", raw("lnbc1", pf), "100000000000"},
		{"no amount", raw("lnbc", pf), ""},
		{"pico at the bound", raw("lnbc9223372036854775800p", pf), "922337203685477580"},
		{"pico past the bound", raw("lnbc9223372036854775810p", pf), "-"},
		{"pico not ending in 0", raw("lnbc1001p", pf), "-"},
		{"whole units past the bound", raw("lnbc9223373", pf), "-"},
		{"twenty-digit pico", raw("lnbc99999999999999999990p", pf), "-"},
		{"bech32m", snp05test.Raw("lnbc1n", []snp05test.Field{pf}, nil, true), "-"},
		{"upper case", strings.ToUpper(raw("lnbc1n", pf)), "-"},
		{"a dash in the currency", raw("lnb-c1n", pf), "-"},
		{"an underscore in the currency", raw("lnbc_1n", pf), "-"},
		{"no currency", raw("ln1n", pf), "-"},
		{"not ln", raw("lpbc1n", pf), "-"},
		{"an unknown multiplier", raw("lnbc1x", pf), "-"},
		{"a multiplier without digits", raw("lnbcm", pf), ""}, // currency bcm, no amount
		{"no p", raw("lnbc1n", hf), "-"},
		{"two p", raw("lnbc1n", pf, pf), "-"},
		{"a p of 51 words", raw("lnbc1n", snp05test.Field{Type: 1, Data: pf.Data[:51]}), "-"},
		{"p with its padding set", raw("lnbc1n", pad), "-"},
		{"a field cut short", tail(6, 0, 10, 1), "-"},
		{"one word left", tail(6), "-"},
		{"two words left", tail(6, 0), "-"},
		{"too short", snp05test.Encode("lnbc1n", make([]byte, 110), false), "-"},
		{"past 7089 characters", raw("lnbc1n", pf, snp05test.Field{Type: 13, Data: make([]byte, 1023)}, snp05test.Field{Type: 13, Data: make([]byte, 1023)},
			snp05test.Field{Type: 13, Data: make([]byte, 1023)}, snp05test.Field{Type: 13, Data: make([]byte, 1023)},
			snp05test.Field{Type: 13, Data: make([]byte, 1023)}, snp05test.Field{Type: 13, Data: make([]byte, 1023)},
			snp05test.Field{Type: 13, Data: make([]byte, 1023)}), "-"},
	} {
		b, ok := snp05.ReadBolt11(c.bolt11)
		switch {
		case c.amount == "-":
			if ok {
				t.Errorf("%s: read %+v", c.name, b)
			}
		case !ok:
			t.Errorf("%s: not read", c.name)
		case b.PaymentHash != hex.EncodeToString(ph[:]):
			t.Errorf("%s: hash %s", c.name, b.PaymentHash)
		case c.amount == "" && b.AmountMsat != nil, c.amount != "" && (b.AmountMsat == nil || b.AmountMsat.String() != c.amount):
			t.Errorf("%s: amount %v, want %q", c.name, b.AmountMsat, c.amount)
		}
	}
}

// readsInBounds is the invariant of the grammar on any string (P3F11-6: no nmilat decoder takes part in a reading
// any more, so nothing is compared with one): it never panics, a reading is the same twice, its payment hash is 64
// lowercase hex and its amount, when it has one, lies in 0…922337203685477580 msat.
func readsInBounds(t *testing.T, s string) {
	t.Helper()
	b, ok := snp05.ReadBolt11(s)
	again, ok2 := snp05.ReadBolt11(s)
	if ok != ok2 || ok && (b.PaymentHash != again.PaymentHash || (b.AmountMsat == nil) != (again.AmountMsat == nil)) {
		t.Fatalf("%q: two readings differ", s)
	}
	if !ok {
		return
	}
	if len(b.PaymentHash) != 64 || strings.ToLower(b.PaymentHash) != b.PaymentHash {
		t.Fatalf("%q: payment hash %q", s, b.PaymentHash)
	}
	if b.AmountMsat != nil && (b.AmountMsat.Sign() < 0 || b.AmountMsat.Cmp(big.NewInt(922337203685477580)) > 0) {
		t.Fatalf("%q: amount %s", s, b.AmountMsat)
	}
}

// FuzzReadBolt11: the grammar never panics on any string, and what it reads is in bounds.
func FuzzReadBolt11(f *testing.F) {
	f.Add(raw("lnbc1n", pField()))
	f.Add(raw("lnbc9223372036854775800p", pField()))
	f.Add("lnbc1notaninvoice")
	f.Fuzz(func(t *testing.T, s string) { readsInBounds(t, s) })
}

// FuzzBolt11Fields builds invoices from fuzzed parts — an amount, a multiplier, field types and lengths, a checksum
// variant — so the fuzzer reaches the grammar's every branch past the checksum, and checks the bounds.
func FuzzBolt11Fields(f *testing.F) {
	f.Add("1", byte('n'), []byte{1, 52, 23, 52}, false)
	f.Add("9223372036854775800", byte('p'), []byte{1, 52, 6, 13}, false)
	f.Add("", byte(0), []byte{1, 52, 1, 52}, true)
	f.Fuzz(func(t *testing.T, digits string, mult byte, layout []byte, m bool) {
		hrp := "lnbc" + digits
		if mult != 0 {
			hrp += string(rune(mult))
		}
		var fields []snp05test.Field
		for i := 0; i+1 < len(layout) && len(fields) < 8; i += 2 {
			typ, n := layout[i]&31, int(layout[i+1])
			if typ == 1 && n == 52 {
				fields = append(fields, pField())
				continue
			}
			fields = append(fields, snp05test.Field{Type: typ, Data: make([]byte, n)})
		}
		readsInBounds(t, snp05test.Raw(hrp, fields, nil, m))
	})
}

// P3F10-2 (P3R10-ATT-01): the payee's server re-checksums a paid invoice as bech32m: Go read it before (nmilat's
// bech32 decoder takes both), the grammar never does — so no reader counts it.
func TestBech32mReceiptNeverReads(t *testing.T) {
	zr := request(t, issuerSK, pub(payeeSK), 1700000000, single(0, 100))
	r := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: ph, CreatedAt: 1700000005,
		Bolt11: snp05test.Raw("lnbc1n", []snp05test.Field{pField()}, nil, true)}
	ev := r.Event()
	if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
		t.Fatal(err)
	}
	r.Bolt11 = raw("lnbc1n", pField())
	read(t, r)
}

// P3F10-1 (P3R10-ATT-02, COR-01, EXT-01): a zap request carrying any lnurl tag is no receipt: no URL is parsed.
func TestLnurlTagNeverReads(t *testing.T) {
	for _, v := range [][]string{{"lnurl", "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns"},
		{"lnurl"}, {"lnurl", "alice@example.com"}, {"lnurl", "\u0085lnurl1"}} {
		z := &snp05.ZapRequest{Payee: pub(payeeSK), AmountMsat: big.NewInt(100), Relays: []string{"wss://relay.example.com"}, CreatedAt: 1700000000,
			Tags: [][]string{{"payee", pub(payeeSK)}, {"e", testOffer}, single(0, 100).Tag(), v}}
		zr, err := z.Sign(snp05test.SK(issuerSK))
		if err != nil {
			t.Fatal(err)
		}
		r := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: ph, CreatedAt: 1700000005}
		ev := r.Event()
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("%q: %v", v, err)
		}
	}
}

// P3F10-4 (P3R10-UX-01): a payout's p is the payee's key; the receipt counts by its signer alone, whatever p says.
func TestPayoutPIsThePayee(t *testing.T) {
	l := hours(3)
	for _, p := range []string{pub(payeeSK), pub(serverSK), pub(strangerSK)} {
		pz := read(t, snp05test.Receipt{Request: request(t, issuerSK, p, 1700000000, single(0, 100)), ServerKey: serverSK, PaymentHash: ph, CreatedAt: 5})
		if vs := snp05.JudgePayouts([]snp05.PaidZap{pz}, l); vs[0].Err != nil || vs[0].PaidMsat.Int64() != 100 {
			t.Errorf("p %s: %v", p[60:], vs[0].Err)
		}
	}
	// The signer check still stops the R9 attack: the issuer signing its own receipt, p its own key.
	pz := read(t, snp05test.Receipt{Request: request(t, issuerSK, pub(issuerSK), 1700000000, single(0, 100)), ServerKey: issuerSK, PaymentHash: ph, CreatedAt: 5})
	if vs := snp05.JudgePayouts([]snp05.PaidZap{pz}, l); !errors.Is(vs[0].Err, snp05.ErrReceiptSigner) {
		t.Fatal(vs[0].Err)
	}
	// PayoutZap writes p = payee, the payee tag and the e tag.
	z, err := snp05.PayoutZap(pub(payeeSK), testOffer, []snp05.Settles{single(0, 100)}, []string{"wss://relay.example.com"}, 1700000000)
	if err != nil || z.Payee != pub(payeeSK) || z.AmountMsat.Int64() != 100 || len(z.Tags) != 3 || z.Tags[1][0] != "e" || z.Tags[1][1] != testOffer {
		t.Fatalf("%+v %v", z, err)
	}
	if _, err := snp05.PayoutZap(pub(payeeSK), "o", []snp05.Settles{single(0, 100)}, nil, 1); !errors.Is(err, snp05.ErrPayoutOffer) {
		t.Fatal(err)
	}
}

// P3F10-5 (P3R10-LAT-01): a payout zap carries exactly one e tag, the offer of what it settles; without it, two, of
// another offer or not 64 lowercase hex, the zap settles nothing for any reader. The issuer's books never judge its
// own payments (N2SF-29, SNPS-0058): pending or settled, such a zap still keeps period 0 paid.
func TestPayoutOfferTag(t *testing.T) {
	l := hours(3)
	for name, tags := range map[string][][]string{
		"none":        {{"payee", pub(payeeSK)}, single(0, 100).Tag()},
		"two":         {{"payee", pub(payeeSK)}, {"e", testOffer}, {"e", testOffer}, single(0, 100).Tag()},
		"another":     {{"payee", pub(payeeSK)}, {"e", strings.Repeat("ab", 32)}, single(0, 100).Tag()},
		"upper case":  {{"payee", pub(payeeSK)}, {"e", strings.ToUpper(testOffer)}, single(0, 100).Tag()},
		"no value":    {{"payee", pub(payeeSK)}, {"e"}, single(0, 100).Tag()},
		"not 64 long": {{"payee", pub(payeeSK)}, {"e", testOffer[1:]}, single(0, 100).Tag()},
	} {
		z := &snp05.ZapRequest{Signer: pub(issuerSK), Payee: pub(payeeSK), ID: rid(77), AmountMsat: big.NewInt(100), Tags: tags}
		pz := snp05.PaidZap{Zap: z, PaymentHash: hex.EncodeToString(ph[:]), ReceiptID: rid(78), ReceiptPubkey: pub(serverSK), ReceiptCreatedAt: 5}
		if vs := snp05.JudgePayouts([]snp05.PaidZap{pz}, l); vs[0].Err == nil {
			t.Errorf("%s: settled %v", name, vs[0].Spans)
		}
		for _, st := range []snp05.SentState{snp05.SentPending, snp05.SentSettled} {
			sent := []snp05.Sent{{Zap: z, PaymentHash: hex.EncodeToString(ph[:]), State: st}}
			tags, _, _, _, err := snp05.PlanSettles([]snp05.Due{{Receipt: rid(0), Period: 0}}, sent, l, nil, big.NewInt(snp05.MaxZapMsat))
			if err != nil || len(tags) != 0 {
				t.Errorf("%s (%d): period 0 planned again: %v %v", name, st, tags, err)
			}
		}
	}
	// An ln: guest's zap: LnGuestZap writes the e tag; without it, or of another offer, it pays nothing.
	off := rid(500)
	lz, err := snp05.LnGuestZap("alice@ln.example", pub(serverSK), []snp05.LnPeriod{{Offer: off, Start: 0, End: 3600, Msat: big.NewInt(1200)}},
		[]string{"wss://relay.example.com"}, 1)
	if err != nil || lz.Tags[1][0] != "e" || lz.Tags[1][1] != off {
		t.Fatalf("%+v %v", lz, err)
	}
	for _, tags := range [][][]string{{lz.Tags[0], lz.Tags[2]}, {lz.Tags[0], {"e", rid(501)}, lz.Tags[2]}} {
		if _, err := snp05.ParseLnPeriods(tags, big.NewInt(1200)); !errors.Is(err, snp05.ErrPayoutOffer) {
			t.Errorf("%v: %v", tags, err)
		}
	}
}
