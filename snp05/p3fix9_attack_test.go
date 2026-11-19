package snp05_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp05/snp05test"
)

// Keys of the P3 R9 attack tests: the issuer, the payee, the payee's LNURL server (and a second one, after an address
// change), a stranger.
const issuerSK, payeeSK, serverSK, server2SK, strangerSK = 0x155e, 0xa11ce, 0xb0b, 0xb0c, 0xbad

var pubs = map[uint64]string{}

// testOffer is the test books' offer (P3F10-5: a payout zap's e tag names it).
var testOffer = fmt.Sprintf("%064x", 0xf00)

// pub is the x-only public key of n (memoized: a ledger asks for its issuer on every zap it judges).
func pub(n uint64) string {
	if p, ok := pubs[n]; ok {
		return p
	}
	ev := nip01.Event{Kind: 1}
	if err := ev.Sign(snp05test.SK(n)); err != nil {
		panic(err)
	}
	pubs[n] = ev.PubKey
	return ev.PubKey
}

func rid(k uint64) string { return fmt.Sprintf("%064x", k+1) }

// books is a Ledger of n hourly periods of offer "o", each a final part rid(k) owing 100 msat to the payee.
type books struct {
	n       uint64
	owed    map[uint64]int64
	servers []string
}

func hours(n uint64) *books {
	b := &books{n: n, owed: map[uint64]int64{}, servers: []string{pub(serverSK)}}
	for k := range n {
		b.owed[k] = 100
	}
	return b
}

func (b *books) Issuer() string           { return pub(issuerSK) }
func (b *books) Payee() string            { return pub(payeeSK) }
func (b *books) ServerKey(k string) bool  { return slices.Contains(b.servers, k) }
func (b *books) AllFinal(snp05.Span) bool { return true }
func (b *books) Owed(s snp05.Span) *big.Int {
	sum := int64(0)
	for p := s.From; p <= s.To; p++ {
		sum += b.owed[p]
	}
	return big.NewInt(sum)
}
func (b *books) Receipt(id string) (snp05.ReceiptRef, bool) {
	for k := range b.n {
		if rid(k) == id {
			return snp05.ReceiptRef{Offer: testOffer, Period: k, Final: true}, true
		}
	}
	return snp05.ReceiptRef{}, false
}

// request is a signed payout zap request: signer key, p, settles tags (the payee tag first), created_at at.
func request(t testing.TB, signer uint64, p string, at uint64, ss ...snp05.Settles) nip01.Event {
	t.Helper()
	z := &snp05.ZapRequest{Payee: p, AmountMsat: new(big.Int), Relays: []string{"wss://relay.example.com"}, CreatedAt: at,
		Tags: [][]string{{"payee", pub(payeeSK)}, {"e", testOffer}}}
	for _, s := range ss {
		z.AmountMsat.Add(z.AmountMsat, s.Msat)
		z.Tags = append(z.Tags, s.Tag())
	}
	ev, err := z.Sign(snp05test.SK(signer))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func single(k uint64, msat int64) snp05.Settles {
	return snp05.Settles{First: rid(k), Msat: big.NewInt(msat)}
}

func hash(n byte) [32]byte { return sha256.Sum256([]byte{n}) }

// tagOf returns the first tag of ts named n.
func tagOf(ts [][]string, n string) []string {
	for _, t := range ts {
		if len(t) > 0 && t[0] == n {
			return t
		}
	}
	panic("no " + n + " tag")
}

// dropTag returns ts without its tags named n.
func dropTag(ts [][]string, n string) [][]string {
	var out [][]string
	for _, t := range ts {
		if len(t) == 0 || t[0] != n {
			out = append(out, t)
		}
	}
	return out
}

// read is ReadZapReceipt that must succeed.
func read(t testing.TB, r snp05test.Receipt) snp05.PaidZap {
	t.Helper()
	ev := r.Event()
	pz, err := snp05.ReadZapReceipt(&ev)
	if err != nil {
		t.Fatalf("the server's receipt does not read: %v", err)
	}
	return pz
}

// P3F9-1 (P3R9-AUD-02, EXT-03): a zap receipt counts only after the full NIP-57 read. The server's own receipt reads,
// with every field of its PaidZap from the event; every forgery or ambiguity is receipt-invalid.
func TestReadZapReceipt(t *testing.T) {
	zr := request(t, issuerSK, pub(payeeSK), 1700000000, single(0, 100))
	good := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005}
	pz := read(t, good)
	ev := good.Event()
	h := hash(1)
	if pz.ReceiptID != ev.ID || pz.ReceiptPubkey != pub(serverSK) || pz.ReceiptCreatedAt != 1700000005 ||
		pz.PaymentHash != fmt.Sprintf("%x", h[:]) || pz.Zap.ID != zr.ID || pz.Zap.Signer != pub(issuerSK) || pz.Zap.Payee != pub(payeeSK) {
		t.Fatalf("%+v", pz)
	}
	// Any feature bit is read: two readers knowing different features must agree.
	read(t, snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1, Features: []uint16{14, 100}})
	// P3F12-1: created_at 2^53 − 1 reads; above it the receipt is not valid (SNP-01), whatever the value.
	read(t, snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1<<53 - 1})
	for _, at := range []uint64{1 << 53, 1<<53 + 1, 1 << 63, 1<<64 - 1} {
		ev := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: at}.Event()
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Fatalf("created_at %d: %v, want receipt-invalid", at, err)
		}
	}

	pretty, _ := json.MarshalIndent(zr, "", " ")
	canonB, _ := snp05.CanonicalZapRequest(&zr)
	canon := string(canonB)
	other := request(t, issuerSK, pub(payeeSK), 1700000001, single(1, 100))
	otherCanon, _ := snp05.CanonicalZapRequest(&other)
	unsigned := zr
	unsigned.Sig = strings.Repeat("0", 128)
	unsignedJSON, _ := snp05.CanonicalZapRequest(&unsigned)
	withNonce := zr
	withNonce.Tags = append(slices.Clone(zr.Tags), []string{"nonce", "1", "0"})
	if err := withNonce.Sign(snp05test.SK(issuerSK)); err != nil {
		t.Fatal(err)
	}
	edit := func(f func([][]string) [][]string) func([][]string) [][]string { return f }
	for name, r := range map[string]snp05test.Receipt{
		"two bolt11 tags":      {Tags: edit(func(ts [][]string) [][]string { return append(ts, tagOf(ts, "bolt11")) })},
		"two description tags": {Tags: edit(func(ts [][]string) [][]string { return append(ts, tagOf(ts, "description")) })},
		"two p tags":           {Tags: edit(func(ts [][]string) [][]string { return append(ts, []string{"p", pub(strangerSK)}) })},
		"no bolt11":            {Tags: edit(func(ts [][]string) [][]string { return dropTag(ts, "bolt11") })},
		"no description":       {Tags: edit(func(ts [][]string) [][]string { return dropTag(ts, "description") })},
		"the receipt's p not the request's": {Tags: edit(func(ts [][]string) [][]string {
			return append([][]string{{"p", pub(strangerSK)}}, ts[1:]...)
		})},
		"a nonce tag on the receipt":                               {Tags: edit(func(ts [][]string) [][]string { return append(ts, []string{"nonce", "1", "0"}) })},
		"the description pretty-printed (not the canonical bytes)": {Description: string(pretty), HashOf: string(pretty)},
		"the description a request with a bad signature":           {Description: string(unsignedJSON)},
		"the invoice 1 msat short":                                 {AmountMsat: 99},
		"a bolt11 that does not decode":                            {Bolt11: "lnbc1notaninvoice"},
	} {
		r.Request, r.ServerKey, r.PaymentHash, r.CreatedAt = zr, serverSK, hash(1), 1700000005
		ev := r.Event()
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// P3F10-2: the invoice's description hash is not read: a receipt whose h hashes other bytes, or another request,
	// reads (its description's request is the payment's).
	for name, r := range map[string]snp05test.Receipt{
		"the description another zap request than the invoice's": {Description: string(otherCanon), HashOf: canon},
		"the invoice's h over other bytes":                       {HashOf: "x"},
	} {
		r.Request, r.ServerKey, r.PaymentHash, r.CreatedAt = zr, serverSK, hash(1), 1700000005
		read(t, r)
		_ = name
	}
	// A request carrying a nonce tag: never read (NIP-13 is never taken on either event).
	n := snp05test.Receipt{Request: withNonce, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 5}
	if nev := n.Event(); func() error { _, err := snp05.ReadZapReceipt(&nev); return err }() == nil {
		t.Error("a request with a nonce tag read")
	}
	// A forged signature (the server's key named, the stranger signing), another kind, a bolt11 one character off.
	forged := good.Event()
	forged.Sig = strings.Repeat("1", 128)
	kind := good.Event()
	kind.Kind = 9734
	off := good
	inv := good.Invoice()
	off.Bolt11 = inv[:len(inv)-1] + string("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[(strings.IndexByte("qpzry9x8gf2tvdw0s3jn54khce6mua7l", inv[len(inv)-1])+1)%32])
	offEv := off.Event()
	for name, ev := range map[string]nip01.Event{"a forged signature": forged, "kind 9734": kind, "a bolt11 checksum off": offEv} {
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := snp05.ReadZapReceipt(nil); !errors.Is(err, snp05.ErrReceiptInvalid) {
		t.Error("nil")
	}
}

// paidOf judges payments and returns each verdict's receipt id suffix and error, and the <paid> total.
func judged(ps []snp05.PaidZap, l snp05.Ledger) ([]string, int64) {
	var out []string
	paid := int64(0)
	for _, v := range snp05.JudgePayouts(ps, l) {
		out = append(out, fmt.Sprintf("%s:%v", v.Paid.ReceiptID[56:], v.Err))
		paid += v.PaidMsat.Int64()
	}
	return out, paid
}

// P3F9-1 (P3R9-COR-01, ATT-03): the issuer writes its own key as p and signs its own receipts for a payout it never
// made: the receipt is signed by no key the ledger's ServerKey names, so no reader counts it.
func TestIssuerSelfSignedReceiptNeverCounts(t *testing.T) {
	l := hours(3)
	zr := request(t, issuerSK, pub(issuerSK), 1700000000, single(0, 100))
	pz := read(t, snp05test.Receipt{Request: zr, ServerKey: issuerSK, PaymentHash: hash(0xab), CreatedAt: 1})
	vs := snp05.JudgePayouts([]snp05.PaidZap{pz}, l)
	if !errors.Is(vs[0].Err, snp05.ErrReceiptSigner) || vs[0].PaidMsat.Sign() != 0 {
		t.Fatal(vs[0].Err)
	}
	// The issuer naming the server's key as p but signing the receipt itself: the same.
	zr2 := request(t, issuerSK, pub(serverSK), 1700000000, single(0, 100))
	pz2 := read(t, snp05test.Receipt{Request: zr2, ServerKey: issuerSK, PaymentHash: hash(0xab), CreatedAt: 1,
		Tags: func(ts [][]string) [][]string { return ts }})
	if vs := snp05.JudgePayouts([]snp05.PaidZap{pz2}, l); !errors.Is(vs[0].Err, snp05.ErrReceiptSigner) {
		t.Fatal(vs[0].Err)
	}
}

// P3F9-1 (P3R9-PAR-01): a stranger copies a real payout's payment hash off a relay into its own zap request and
// receipt, dated earlier. Its request is not the issuer's, so it never takes the hash's one receipt: the real
// payment is judged in every order, and <paid> stays 100. The same when the stranger's receipt is signed by the
// payee's server itself (a stranger's real zap to the same server can never carry the hash, but the rule does not
// lean on that).
func TestHashStealNeverErasesAPayout(t *testing.T) {
	l := hours(3)
	realPay := read(t, snp05test.Receipt{Request: request(t, issuerSK, pub(serverSK), 1700000000, single(0, 100)), ServerKey: serverSK,
		PaymentHash: hash(7), CreatedAt: 1700000005})
	selfSigned := read(t, snp05test.Receipt{Request: request(t, strangerSK, pub(strangerSK), 1, single(0, 100)), ServerKey: strangerSK,
		PaymentHash: hash(7), CreatedAt: 0})
	serverSigned := read(t, snp05test.Receipt{Request: request(t, strangerSK, pub(serverSK), 1, single(0, 100)), ServerKey: serverSK,
		PaymentHash: hash(7), CreatedAt: 0})
	for name, c := range map[string]struct {
		extra snp05.PaidZap
		err   error
	}{
		"its own key as p and signer":                 {selfSigned, snp05.ErrReceiptSigner},
		"the server's key as p, signed by the server": {serverSigned, snp05.ErrPayoutSigner},
	} {
		for _, in := range [][]snp05.PaidZap{{c.extra, realPay}, {realPay, c.extra}} {
			vs := snp05.JudgePayouts(in, l)
			if !errors.Is(vs[0].Err, c.err) || vs[1].Err != nil || vs[1].PaidMsat.Int64() != 100 {
				got, paid := judged(in, l)
				t.Fatalf("%s: %v <paid> %d", name, got, paid)
			}
		}
	}
	// An ln: guest, the same.
	off := rid(500)
	ll := lnBooks{offer: off}
	lz, err := snp05.LnGuestZap("alice@ln.example", pub(serverSK), []snp05.LnPeriod{{Offer: off, Start: 0, End: 3600, Msat: big.NewInt(1200)}},
		[]string{"wss://relay.example.com"}, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	lev, err := lz.Sign(snp05test.SK(issuerSK))
	if err != nil {
		t.Fatal(err)
	}
	sz := *lz
	sz.Payee = pub(strangerSK)
	sev, err := sz.Sign(snp05test.SK(strangerSK))
	if err != nil {
		t.Fatal(err)
	}
	lreal := read(t, snp05test.Receipt{Request: lev, ServerKey: serverSK, PaymentHash: hash(8), CreatedAt: 1700000005})
	lsteal := read(t, snp05test.Receipt{Request: sev, ServerKey: strangerSK, PaymentHash: hash(8), CreatedAt: 0})
	vs := snp05.JudgeLnPayouts([]snp05.PaidZap{lsteal, lreal}, "alice@ln.example", ll)
	if !errors.Is(vs[0].Err, snp05.ErrReceiptSigner) || vs[1].Err != nil || vs[1].PaidMsat.Int64() != 1200 {
		t.Fatal(vs[0].Err, vs[1].Err)
	}
}

type lnBooks struct{ offer string }

func (l lnBooks) Issuer() string          { return pub(issuerSK) }
func (l lnBooks) ServerKey(k string) bool { return k == pub(serverSK) }
func (l lnBooks) Owed(offer string, start, end uint64) (*big.Int, bool) {
	if offer != l.offer || start != 0 || end != 3600 {
		return nil, false
	}
	return big.NewInt(1200), true
}

func (l lnBooks) PeriodEnd(offer string, start uint64) (uint64, bool) {
	return 3600, offer == l.offer && start == 0
}

// P3F9-1: a payee that moved its Lightning address has two server keys; receipts of either count, a third key's never.
func TestPayeeAddressChange(t *testing.T) {
	l := hours(3)
	l.servers = append(l.servers, pub(server2SK))
	a := read(t, snp05test.Receipt{Request: request(t, issuerSK, pub(serverSK), 1, single(0, 100)), ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 10})
	b := read(t, snp05test.Receipt{Request: request(t, issuerSK, pub(server2SK), 2, single(1, 100)), ServerKey: server2SK, PaymentHash: hash(2), CreatedAt: 20})
	if _, paid := judged([]snp05.PaidZap{a, b}, l); paid != 200 {
		t.Fatal(paid)
	}
	l.servers = l.servers[:1]
	if got, paid := judged([]snp05.PaidZap{a, b}, l); paid != 100 || !strings.Contains(got[1], "receipt-signer") {
		t.Fatal(got, paid)
	}
}

func zapOf(t testing.TB, ev nip01.Event) *snp05.ZapRequest {
	t.Helper()
	z, err := snp05.ParseZapRequest(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func sentOf(z *snp05.ZapRequest, h byte, st snp05.SentState, at uint64) snp05.Sent {
	x := hash(h)
	return snp05.Sent{Zap: z, PaymentHash: fmt.Sprintf("%x", x[:]), State: st, SettledAt: at}
}

func periodsOf(ss []snp05.Settles) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.First[60:]+"="+s.Msat.String())
	}
	return out
}

// P3F9-4 (P3R9-MON-01, AUD-01): the planner takes every amount from the ledger, so a planned tag always carries what
// the books judge it with: paid once, the period is never planned again.
func TestPlanSettlesPaysTheLedgersAmount(t *testing.T) {
	l := hours(4)
	l.owed[2] = 250
	due := []snp05.Due{{Receipt: rid(2), Period: 2}}
	ss, _, _, _, err := snp05.PlanSettles(due, nil, l, nil, big.NewInt(snp05.MaxZapMsat))
	if err != nil || len(ss) != 1 || ss[0].Msat.Int64() != 250 {
		t.Fatal(periodsOf(ss), err)
	}
	paid := zapOf(t, request(t, issuerSK, pub(serverSK), 1, ss...))
	for run := range 3 {
		ss, rest, _, _, err := snp05.PlanSettles(due, []snp05.Sent{sentOf(paid, 1, snp05.SentSettled, 5)}, l, nil, big.NewInt(snp05.MaxZapMsat))
		if err != nil || len(ss) != 0 || len(rest) != 0 {
			t.Fatalf("run %d: %v %v", run, periodsOf(ss), err)
		}
	}
}

// P3R9-COR-03: a tag refused already-paid whose msat is not what it names is no gift: its other periods are owed again
// whatever the wallet order. A tag whose msat is right stays a gift (never repaid).
func TestShortTagOverAPaidPeriodIsNoGift(t *testing.T) {
	l := hours(10)
	paid6 := zapOf(t, request(t, issuerSK, pub(serverSK), 1, single(6, 100)))
	short := zapOf(t, request(t, issuerSK, pub(serverSK), 2, snp05.Settles{First: rid(5), Msat: big.NewInt(1), Last: rid(7)}))
	full := zapOf(t, request(t, issuerSK, pub(serverSK), 3, snp05.Settles{First: rid(5), Msat: big.NewInt(300), Last: rid(7)}))
	due := []snp05.Due{{Receipt: rid(5), Period: 5}, {Receipt: rid(6), Period: 6}, {Receipt: rid(7), Period: 7}}
	for name, c := range map[string]struct {
		sent []snp05.Sent
		want []string
	}{
		"short, settled after the single": {[]snp05.Sent{sentOf(paid6, 1, snp05.SentSettled, 1), sentOf(short, 2, snp05.SentSettled, 2)},
			[]string{"0006=100", "0008=100"}},
		"short, settled before the single": {[]snp05.Sent{sentOf(paid6, 1, snp05.SentSettled, 2), sentOf(short, 2, snp05.SentSettled, 1)},
			[]string{"0006=100", "0008=100"}},
		"full, settled after the single: a gift": {[]snp05.Sent{sentOf(paid6, 1, snp05.SentSettled, 1), sentOf(full, 3, snp05.SentSettled, 2)}, nil},
	} {
		ss, _, _, _, err := snp05.PlanSettles(due, c.sent, l, nil, big.NewInt(snp05.MaxZapMsat))
		if got := periodsOf(ss); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v (%v), want %v", name, got, err, c.want)
		}
	}
}

// P3F9-3 (P3R9-ATT-02): a payee's server holds the HTLC past the issuer's pay timeout and settles it after the retry
// would have been sent. The timed-out payment is pending (never failed) until the wallet shows the outcome, so its
// periods are never planned again; once it settles, they are paid exactly once.
func TestHoldPastTimeoutNeverPaysTwice(t *testing.T) {
	l := hours(24)
	var due []snp05.Due
	for k := range uint64(24) {
		due = append(due, snp05.Due{Receipt: rid(k), Period: k})
	}
	ss, _, _, _, err := snp05.PlanSettles(due, nil, l, nil, big.NewInt(snp05.MaxZapMsat))
	if err != nil || len(ss) != 24 {
		t.Fatal(len(ss), err)
	}
	z1 := zapOf(t, request(t, issuerSK, pub(serverSK), 1, ss...))
	timedOut := sentOf(z1, 1, snp05.SentPending, 0)
	if again, _, _, _, err := snp05.PlanSettles(due, []snp05.Sent{timedOut}, l, nil, big.NewInt(snp05.MaxZapMsat)); err != nil || len(again) != 0 {
		t.Fatal("a timed-out payment's periods planned again", periodsOf(again), err)
	}
	timedOut.State, timedOut.SettledAt = snp05.SentSettled, 100
	if again, _, _, _, err := snp05.PlanSettles(due, []snp05.Sent{timedOut}, l, nil, big.NewInt(snp05.MaxZapMsat)); err != nil || len(again) != 0 {
		t.Fatal("periods of the late-settled payment planned again", periodsOf(again), err)
	}
}

// P3F9-7 (P3R9-LAT-01): planning over a payee's settled history of 20 000 single-tag payments is linear.
func TestPlanSettlesScale(t *testing.T) {
	const n = 20000
	l := hours(n + 1)
	sent := make([]snp05.Sent, 0, n)
	for k := range uint64(n) {
		z := &snp05.ZapRequest{Signer: pub(issuerSK), Payee: pub(serverSK), ID: fmt.Sprintf("%064x", k+1), AmountMsat: big.NewInt(100),
			Tags: [][]string{{"payee", pub(payeeSK)}, {"e", testOffer}, single(k, 100).Tag()}}
		sent = append(sent, snp05.Sent{Zap: z, PaymentHash: fmt.Sprintf("%064x", 0x10000000+k), State: snp05.SentSettled, SettledAt: 1000 + k})
	}
	l.servers = nil
	rec := map[string]uint64{}
	for k := range uint64(n + 1) {
		rec[rid(k)] = k
	}
	fast := &indexed{books: l, ids: rec}
	start := time.Now()
	ss, rest, _, _, err := snp05.PlanSettles([]snp05.Due{{Receipt: rid(n), Period: n}}, sent, fast, nil, big.NewInt(snp05.MaxZapMsat))
	took := time.Since(start)
	if err != nil || len(ss) != 1 || ss[0].First != rid(n) || len(rest) != 0 {
		t.Fatal(periodsOf(ss), err)
	}
	if took > 2*time.Second { // ≈ 60 ms on a quiet host; a per-span copy grows as n²
		t.Fatalf("20 000 payments planned in %v", took)
	}
}

// indexed is books with an O(1) receipt lookup, for the scale test.
type indexed struct {
	*books
	ids map[string]uint64
}

func (x *indexed) Receipt(id string) (snp05.ReceiptRef, bool) {
	k, ok := x.ids[id]
	return snp05.ReceiptRef{Offer: testOffer, Period: k, Final: true}, ok
}

func (x *indexed) Owed(s snp05.Span) *big.Int { return big.NewInt(int64(s.To-s.From+1) * 100) }

// FuzzReadZapReceipt (P3F9-1): whatever a relay hands a reader — the receipt's tags, its bolt11 or its description
// edited, its created_at anything — ReadZapReceipt never panics, and a receipt it reads has every PaidZap field from
// the event: its id, signer and created_at, its zap request the description's, its payment hash 64 lowercase hex.
func FuzzReadZapReceipt(f *testing.F) {
	zr := request(f, issuerSK, pub(serverSK), 1700000000, single(0, 100))
	base := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 5}
	inv := base.Invoice()
	f.Add(uint8(0), 0, "", uint64(5))
	f.Add(uint8(1), len(inv)-1, "q", uint64(1<<53))
	f.Add(uint8(2), 10, "\"", uint64(0))
	f.Fuzz(func(t *testing.T, which uint8, at int, with string, createdAt uint64) {
		r := base
		r.CreatedAt = createdAt
		switch which % 4 {
		case 1: // edit the bolt11
			if at >= 0 && at < len(inv) {
				r.Bolt11 = inv[:at] + with + inv[at+1:]
			}
		case 2: // edit the description
			d, _ := snp05.CanonicalZapRequest(&zr)
			if at >= 0 && at < len(d) {
				r.Description = string(d[:at]) + with + string(d[at+1:])
			}
		case 3: // add a tag
			r.Tags = func(ts [][]string) [][]string { return append(ts, []string{with, with}) }
		}
		ev := r.Event()
		pz, err := snp05.ReadZapReceipt(&ev)
		if err != nil {
			if !errors.Is(err, snp05.ErrReceiptInvalid) {
				t.Fatal(err)
			}
			return
		}
		if pz.ReceiptID != ev.ID || pz.ReceiptPubkey != ev.PubKey || pz.ReceiptCreatedAt != ev.CreatedAt || pz.ReceiptCreatedAt > 1<<53-1 || pz.Zap == nil ||
			len(pz.PaymentHash) != 64 || strings.ToLower(pz.PaymentHash) != pz.PaymentHash {
			t.Fatalf("%+v", pz)
		}
	})
}
