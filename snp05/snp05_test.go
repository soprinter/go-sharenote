package snp05

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp04"
)

type vecFile struct {
	Offer      nip01.Event
	RelayNotes []string  `json:"relay_notes"`
	ShownAt    []*uint64 `json:"relay_shown_at"`
	Receipts   []struct {
		Case    string
		Receipt nip01.Event
		Expect  []string
		Omitted []string
	}
	Cutoffs []struct {
		Case    string
		Receipt nip01.Event
		ShownAt []*uint64 `json:"shown_at"`
		Cutoff  uint64
		Expect  []string
	}
	Malformed []struct {
		Case      string
		Offer     *nip01.Event
		Receipt   nip01.Event
		Malformed bool
	}
	Equivocation struct {
		Receipts []nip01.Event
		Expect   string
		Alone    []string `json:"second_receipt_alone"`
	}
	EquivocationPairs []struct {
		Case         string
		Receipts     []nip01.Event
		Equivocation bool
		Cutoff       uint64
		ShownAt      []*uint64 `json:"shown_at"`
		Expect       [][]string
	} `json:"equivocation_pairs"`
	DestinationRequest struct {
		Request  nip01.Event
		OwedMsat int64 `json:"owed_msat"`
		Invoices []struct {
			Case, HRP string
			Pay       bool
		}
	} `json:"destination_request"`
}

func load(t testing.TB) vecFile {
	var v vecFile
	vectors.Load(t, "snp05.json", &v)
	return v
}

const issuerSK = 0x155E

func sk(n uint64) string { return fmt.Sprintf("%064x", n) }

func offerOf(t testing.TB, v vecFile) *snp04.Offer {
	o, err := snp04.ParseOffer(&v.Offer)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func found(t testing.TB, v vecFile) []Found { return foundAt(t, v, v.ShownAt) }

// foundAt is the relay notes, each shown on the offer's relays at shown[i] (nil: unknown).
func foundAt(t testing.TB, v vecFile, shown []*uint64) []Found {
	if len(shown) != len(v.RelayNotes) {
		t.Fatalf("%d shown times for %d notes", len(shown), len(v.RelayNotes))
	}
	out := make([]Found, len(v.RelayNotes))
	for i, h := range v.RelayNotes {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = Found{Record: b, Shown: shown[i]}
	}
	return out
}

// The cutoff is closes, else closed, never after created_at; a note left out is an omission only when shown on the
// offer's relays before it, else late.
func TestVectorCutoffs(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	for _, c := range v.Cutoffs {
		r, err := ParseReceipt(&c.Receipt, o)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		if got := Cutoff(o, r); got != c.Cutoff {
			t.Errorf("%s: cutoff %d, want %d", c.Case, got, c.Cutoff)
		}
		rep := Audit(o, r, foundAt(t, v, c.ShownAt))
		want := append([]string{}, c.Expect...)
		sort.Strings(want)
		if got := rep.Kinds(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", c.Case, got, want)
		}
		if late := len(rep.Late()) == 1; late != (want[0] == "late") || rep.ProvablyFalse() {
			t.Errorf("%s: late %v", c.Case, rep.Late())
		}
	}
}

func TestVectorMalformedClosed(t *testing.T) {
	v := load(t)
	for _, c := range v.Malformed {
		o := offerOf(t, v)
		if c.Offer != nil {
			var err error
			if o, err = snp04.ParseOffer(c.Offer); err != nil {
				t.Fatalf("%s: %v", c.Case, err)
			}
		}
		r, err := ParseReceipt(&c.Receipt, o)
		var me *MalformedError
		hasClosed := evt.Count(&c.Receipt, "closed") > 0
		if errors.As(err, &me) != c.Malformed || !c.Malformed && (err != nil || (r.Closed != nil) != hasClosed) {
			t.Errorf("%s: %v", c.Case, err)
		}
	}
}

// A built receipt carries closed, and parses back; on an offer with closes it is malformed.
func TestBuildClosed(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	c := snp04.NewContributions(o)
	for _, f := range found(t, v) {
		if _, err := c.Add(f.Record, nil); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewReceipt(o, c, 1731003600)
	if err != nil {
		t.Fatal(err)
	}
	closed := uint64(1731001800)
	r.Closed = &closed
	ev, parsed, err := r.Build(sk(issuerSK), o)
	if err != nil || parsed.Closed == nil || *parsed.Closed != closed || Cutoff(o, parsed) != closed {
		t.Fatal(err, parsed)
	}
	if last := ev.Tags[len(ev.Tags)-1]; !reflect.DeepEqual(last, []string{"closed", "1731001800"}) {
		t.Fatal(last)
	}
	if Equivocates(o, parsed, r) {
		t.Fatal("closed is not compared")
	}
	withCloses := *o
	closes := uint64(1731002000)
	withCloses.Closes = &closes
	var me *MalformedError
	if _, err := ParseReceipt(&ev, &withCloses); !errors.As(err, &me) {
		t.Fatal(err)
	}
	// With closes, the cutoff is closes, never after created_at.
	if Cutoff(&withCloses, &Receipt{CreatedAt: 1731003600}) != closes || Cutoff(&withCloses, &Receipt{CreatedAt: 1731001000}) != 1731001000 {
		t.Fatal("cutoff with closes")
	}
	// A note known at several times counts by its earliest.
	r2, _ := ParseReceipt(&v.Cutoffs[2].Receipt, o) // closed; Carol's note shown at it
	at := func(n uint64) *uint64 { return &n }
	fs := append(foundAt(t, v, v.Cutoffs[2].ShownAt), foundAt(t, v, []*uint64{nil, nil, nil, at(closed - 1)})[3])
	if r2.Closed == nil || *r2.Closed != 1731001800 {
		t.Fatal(r2.Closed)
	}
	if got := Audit(o, r2, fs).Kinds(); !reflect.DeepEqual(got, []string{"omission"}) {
		t.Fatal(got)
	}
}

func TestVectorReceipts(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	for _, c := range v.Receipts {
		r, err := ParseReceipt(&c.Receipt, o)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		rep := Audit(o, r, found(t, v))
		want := append([]string{}, c.Expect...)
		sort.Strings(want)
		if got := rep.Kinds(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", c.Case, got, want)
		}
		if len(c.Omitted) > 0 {
			var got []string
			for _, k := range rep.Omitted() {
				got = append(got, k.String())
			}
			if !reflect.DeepEqual(got, c.Omitted) {
				t.Errorf("%s: omitted %v, want %v", c.Case, got, c.Omitted)
			}
		}
		if rep.Consistent() != (want[0] == "consistent") {
			t.Errorf("%s: consistent", c.Case)
		}
	}
}

func TestVectorEquivocation(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	a, err := ParseReceipt(&v.Equivocation.Receipts[0], o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseReceipt(&v.Equivocation.Receipts[1], o)
	if err != nil {
		t.Fatal(err)
	}
	if !Equivocates(o, a, b) || v.Equivocation.Expect != string(Equivocation) {
		t.Fatal("pair not equivocated")
	}
	if Equivocates(o, a, a) {
		t.Fatal("identical tags are not equivocation")
	}
	if got := Audit(o, b, found(t, v)).Kinds(); !reflect.DeepEqual(got, v.Equivocation.Alone) {
		t.Fatalf("second alone: %v", got)
	}
	// Republishing the same tags in another order with the same cutoff is not equivocation; at another time, without
	// closed, the cutoff moves: it is.
	re := v.Equivocation.Receipts[0]
	re.Tags = append([][]string{}, re.Tags...)
	re.Tags[2], re.Tags[3] = re.Tags[3], re.Tags[2]
	if err := re.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	c, err := ParseReceipt(&re, o)
	if err != nil || Equivocates(o, a, c) {
		t.Fatal("reordered republish", err)
	}
	re.CreatedAt += 60
	if err := re.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	if c, err = ParseReceipt(&re, o); err != nil || !Equivocates(o, a, c) {
		t.Fatal("a republish moving the cutoff", err)
	}
	other := *b
	other.OfferID = "00"
	if Equivocates(o, a, &other) {
		t.Fatal("receipts of different offers are not compared")
	}
}

// Two receipts equivocate when their tags or cutoffs differ; each is audited at the latest cutoff of both.
func TestVectorEquivocationPairs(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	for _, c := range v.EquivocationPairs {
		var rs []*Receipt
		for i := range c.Receipts {
			r, err := ParseReceipt(&c.Receipts[i], o)
			if err != nil {
				t.Fatalf("%s: %v", c.Case, err)
			}
			rs = append(rs, r)
		}
		if Equivocates(o, rs[0], rs[1]) != c.Equivocation || Equivocates(o, rs[1], rs[0]) != c.Equivocation {
			t.Errorf("%s: equivocation, want %v", c.Case, c.Equivocation)
		}
		if got := LatestCutoff(o, rs...); got != c.Cutoff {
			t.Errorf("%s: cutoff %d, want %d", c.Case, got, c.Cutoff)
		}
		for i, r := range rs {
			want := append([]string{}, c.Expect[i]...)
			sort.Strings(want)
			if got := AuditAt(o, r, foundAt(t, v, c.ShownAt), c.Cutoff).Kinds(); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: receipt %d %v, want %v", c.Case, i, got, want)
			}
		}
	}
}

func TestBuildReproducesVector(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	c := snp04.NewContributions(o)
	for _, f := range found(t, v) {
		if _, err := c.Add(f.Record, nil); err != nil {
			t.Fatal(err)
		}
	}
	want := v.Receipts[0].Receipt
	r, err := NewReceipt(o, c, want.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	ev, parsed, err := r.Build(sk(issuerSK), o)
	if err != nil {
		t.Fatal(err)
	}
	vr, _ := ParseReceipt(&want, o)
	if Equivocates(o, parsed, vr) || !Audit(o, parsed, found(t, v)).Consistent() || ev.PubKey != want.PubKey {
		t.Fatal("built receipt differs from the vector's tags")
	}
	if _, err := NewReceipt(o, snp04.NewContributions(o), 1); !errors.Is(err, snp04.ErrNoNotes) {
		t.Fatal(err)
	}
	if f := Filter(o.Issuer, o.ID); f.Kinds[0] != KindReceipt || f.Tags["e"][0] != o.ID {
		t.Fatal(f)
	}
}

func TestMalformed(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	base := v.Receipts[0].Receipt
	e, rw, p0, n0 := base.Tags[0], base.Tags[1], base.Tags[2], base.Tags[5]
	pay := func(i int, f func(t []string)) []string {
		t := append([]string{}, base.Tags[2+i]...)
		f(t)
		return t
	}
	cases := map[string]struct {
		f   func(ev *nip01.Event)
		key uint64
	}{
		"kind":           {func(ev *nip01.Event) { ev.Kind = 1 }, issuerSK},
		"another signer": {func(*nip01.Event) {}, 0xBAD},
		"content":        {func(ev *nip01.Event) { ev.Content = "x" }, issuerSK},
		"no e":           {func(ev *nip01.Event) { ev.Tags = [][]string{rw, p0, n0} }, issuerSK},
		"two e":          {func(ev *nip01.Event) { ev.Tags = [][]string{e, e, rw, p0, n0} }, issuerSK},
		"other offer":    {func(ev *nip01.Event) { ev.Tags = [][]string{{"e", fmt.Sprintf("%064x", 1)}, rw, p0, n0} }, issuerSK},
		"no reward":      {func(ev *nip01.Event) { ev.Tags = [][]string{e, p0, n0} }, issuerSK},
		"two rewards":    {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, rw, p0, n0} }, issuerSK},
		"reward zero":    {func(ev *nip01.Event) { ev.Tags = [][]string{e, {"reward", "0", "sat"}, p0, n0} }, issuerSK},
		"reward no unit": {func(ev *nip01.Event) { ev.Tags = [][]string{e, {"reward", "1000"}, p0, n0} }, issuerSK},
		"no pay":         {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, n0} }, issuerSK},
		"same identity": {func(ev *nip01.Event) {
			ev.Tags = [][]string{e, rw, p0, pay(0, func(t []string) { t[4] = base.Tags[3][4] }), n0}
		}, issuerSK},
		"same min H":    {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, p0, pay(1, func(t []string) { t[4] = p0[4] }), n0} }, issuerSK},
		"weight 0":      {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, pay(0, func(t []string) { t[3] = "0" }), n0} }, issuerSK},
		"amount padded": {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, pay(0, func(t []string) { t[2] = "0333" }), n0} }, issuerSK},
		"identity upper": {func(ev *nip01.Event) {
			ev.Tags = [][]string{e, rw, pay(0, func(t []string) { t[1] = "A" + t[1][1:] }), n0}
		}, issuerSK},
		"identity off": {func(ev *nip01.Event) {
			ev.Tags = [][]string{e, rw, pay(0, func(t []string) { t[1] = fmt.Sprintf("%064x", 0) }), n0}
		}, issuerSK},
		"short pay":       {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, p0[:4], n0} }, issuerSK},
		"no n":            {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, p0} }, issuerSK},
		"n not a key":     {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, p0, {"n", "sha256d:ab"}} }, issuerSK},
		"n without value": {func(ev *nip01.Event) { ev.Tags = [][]string{e, rw, p0, {"n"}} }, issuerSK},
	}
	for name, c := range cases {
		ev := base
		ev.Tags = append([][]string{}, base.Tags...)
		c.f(&ev)
		if err := ev.Sign(sk(c.key)); err != nil {
			t.Fatal(err)
		}
		var me *MalformedError
		if _, err := ParseReceipt(&ev, o); !errors.As(err, &me) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := base
	bad.Sig = "00" + bad.Sig[2:]
	if _, err := ParseReceipt(&bad, o); err == nil {
		t.Fatal("bad signature")
	}
	noReward := *o
	noReward.Reward = nil
	if _, err := ParseReceipt(&base, &noReward); err == nil {
		t.Fatal("offer without reward")
	}
	// Extra elements and unlisted tags are ignored.
	ev := base
	ev.Tags = append([][]string{{"x", "y"}}, base.Tags...)
	ev.Tags[1] = append(append([]string{}, ev.Tags[1]...), "extra")
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReceipt(&ev, o); err != nil {
		t.Fatal(err)
	}
}

func TestAuditEdges(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	r, _ := ParseReceipt(&v.Receipts[0].Receipt, o)
	// Nothing found: every listed note unverified; no pay check.
	rep := Audit(o, r, nil)
	if got := rep.Kinds(); !reflect.DeepEqual(got, []string{"unverified"}) || len(rep.Findings) != 4 || rep.ProvablyFalse() {
		t.Fatal(got)
	}
	// Garbage and duplicate finds are harmless.
	fs := append(found(t, v), Found{Record: []byte("junk")}, found(t, v)[0])
	if !Audit(o, r, fs).Consistent() {
		t.Fatal("junk or repeats changed the audit")
	}
	// A listed note that does not answer (bound elsewhere): provably false, and the pay weights then disagree.
	stray, err := snp01.Mine(t.Context(), snp01.Record{Algorithm: "sha256d", Identity: r.Pays[0].Identity, ZBit: snp01.ZBit{Z: 8}, Binding: []byte{1}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sn snp01.Note
	_ = snp01.Hash(&sn, stray)
	r2 := *r
	r2.Notes = append(append([]snp01.Key{}, r.Notes...), sn.Key())
	rep = Audit(o, &r2, append(found(t, v), Found{Record: stray}))
	if got := rep.Kinds(); !reflect.DeepEqual(got, []string{"provably false: notes", "provably false: pay"}) || !rep.ProvablyFalse() {
		t.Fatal(got)
	}
	// A pay tag for an identity with no listed note breaks pay.
	r3 := *r
	r3.Pays = append(append([]Pay{}, r.Pays...), Pay{Identity: [32]byte{9}, Amount: big.NewInt(0), Weight: big.NewInt(1), MinH: [32]byte{9}})
	if got := Audit(o, &r3, found(t, v)).Kinds(); !reflect.DeepEqual(got, []string{"provably false: pay"}) { // a weight-1 recipient gets 0: amounts still follow
		t.Fatal(got)
	}
	// Equal remainders and min H cannot be split: amounts cannot follow.
	r4 := *r
	r4.Pays = []Pay{{Amount: big.NewInt(1), Weight: big.NewInt(1)}, {Amount: big.NewInt(0), Weight: big.NewInt(1)}}
	r4.Reward.Amount = big.NewInt(1)
	if amountsFollow(&r4) {
		t.Fatal("undefined split followed")
	}
	if (Finding{Kind: Omission}).ProvablyFalse() {
		t.Fatal()
	}
}

func TestDestinationRequest(t *testing.T) {
	v := load(t)
	o := offerOf(t, v)
	dr := v.DestinationRequest
	if _, err := ParseDestinationRequest(&dr.Request); err == nil {
		t.Fatal("the vector rumor has no id; parsing requires one")
	}
	// The vector rumor is shown without its id: compute it, then parse.
	rumor := dr.Request
	rumor.ID = evt.ID(&rumor)
	req, err := ParseDestinationRequest(&rumor)
	if err != nil {
		t.Fatal(err)
	}
	if req.OwedMsat().Int64() != dr.OwedMsat || req.Unit != UnitSat {
		t.Fatal(req)
	}
	// The issuer's builder gives the same rumor from the receipt.
	r, _ := ParseReceipt(&v.Receipts[0].Receipt, o)
	built, err := NewDestinationRequest(r, req.Identity, rumor.Content, rumor.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if b := built.Rumor(); b.ID != rumor.ID {
		t.Fatalf("built %v", b)
	}
	if _, err := NewDestinationRequest(r, fmt.Sprintf("%064x", 5), "", 1); !errors.Is(err, ErrNoPay) {
		t.Fatal(err)
	}
	usd := *r
	usd.Reward.Unit = "usd"
	if _, err := NewDestinationRequest(&usd, req.Identity, "", 1); !errors.Is(err, ErrUnit) {
		t.Fatal(err)
	}
	for _, c := range dr.Invoices {
		msat, ok := HRPMsat(c.HRP, "lnbc")
		pay := ok && msat != nil && msat.Int64() == dr.OwedMsat
		if pay != c.Pay {
			t.Errorf("%s: pay %v", c.Case, pay)
		}
		reply := built.Reply(c.HRP+"1qqqqsomedata", 1731004100)
		inv, err := built.CheckReply(&reply, "lnbc", false)
		if (err == nil) != c.Pay {
			t.Errorf("%s: CheckReply %q %v", c.Case, inv, err)
		}
	}
	good := built.Reply("lnbc2220n1pjqqqq", 1)
	if _, err := built.CheckReply(&good, "lnbc", true); !errors.Is(err, ErrPaidAgain) {
		t.Fatal("paid twice")
	}
	for name, mut := range map[string]func(e *nip01.Event){
		"other author": func(e *nip01.Event) { e.PubKey = built.Issuer },
		"other e":      func(e *nip01.Event) { e.Tags = [][]string{{"e", fmt.Sprintf("%064x", 1)}} },
		"kind":         func(e *nip01.Event) { e.Kind = 1 },
	} {
		e := good
		mut(&e)
		e.ID = evt.ID(&e)
		if _, err := built.CheckReply(&e, "lnbc", false); !errors.Is(err, ErrReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := good
	bad.Content = "not an invoice"
	bad.ID = evt.ID(&bad)
	if _, err := built.CheckReply(&bad, "lnbc", false); !errors.Is(err, ErrInvoice) {
		t.Fatal(err)
	}
	none := built.Reply("lnbc1pjqqqq", 1)
	if _, err := built.CheckReply(&none, "lnbc", false); !errors.Is(err, ErrAmount) {
		t.Fatal(err)
	}
}

func TestParseRequestRefusals(t *testing.T) {
	v := load(t)
	base := v.DestinationRequest.Request
	cases := map[string]func(e *nip01.Event){
		"kind":         func(e *nip01.Event) { e.Kind = 4 },
		"no p":         func(e *nip01.Event) { e.Tags = e.Tags[1:] },
		"amount zero":  func(e *nip01.Event) { e.Tags[2] = []string{"amount", "0", "sat"} },
		"amount short": func(e *nip01.Event) { e.Tags[2] = []string{"amount", "1"} },
		"unit usd":     func(e *nip01.Event) { e.Tags[2] = []string{"amount", "1", "usd"} },
		"e not hex":    func(e *nip01.Event) { e.Tags[1] = []string{"e", "x"} },
		"two e":        func(e *nip01.Event) { e.Tags = append(e.Tags, e.Tags[1]) },
	}
	for name, f := range cases {
		e := base
		e.Tags = append([][]string{}, base.Tags...)
		f(&e)
		e.ID = evt.ID(&e)
		if _, err := ParseDestinationRequest(&e); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
	e := base
	e.Tags = [][]string{base.Tags[0], base.Tags[1], {"amount", "222000", "msat"}}
	e.ID = evt.ID(&e)
	if r, err := ParseDestinationRequest(&e); err != nil || r.OwedMsat().Int64() != 222000 {
		t.Fatal(err)
	}
}

func TestHRP(t *testing.T) {
	cases := []struct {
		hrp, network string
		msat         int64 // -1: no amount
		ok           bool
	}{
		{"lnbc", "lnbc", -1, true},
		{"lnbc1", "lnbc", 100_000_000_000, true},
		{"lnbc2m", "lnbc", 200_000_000, true},
		{"lnbc25u", "lnbc", 2_500_000, true},
		{"lnbc2220n", "lnbc", 222_000, true},
		{"lnbc10p", "lnbc", 1, true},
		{"lnbc1p", "lnbc", 0, false},  // a tenth of a millisatoshi
		{"lnbc01n", "lnbc", 0, false}, // leading zero
		{"lnbc0n", "lnbc", 0, false},  // zero
		{"lnbcn", "lnbc", 0, false},   // multiplier without amount
		{"lnbc2x", "lnbc", 0, false},  // unknown multiplier
		{"lnbcrt2220n", "lnbc", 0, false},
		{"lntb2220n", "lnbc", 0, false},
		{"lntb2220n", "lntb", 222_000, true},
		{"lnbc2220n", "", 0, false},
	}
	for _, c := range cases {
		msat, ok := HRPMsat(c.hrp, c.network)
		if ok != c.ok || ok && (c.msat == -1) != (msat == nil) || ok && msat != nil && msat.Int64() != c.msat {
			t.Errorf("%s/%s: %v %v", c.hrp, c.network, msat, ok)
		}
	}
	if m, ok := InvoiceMsat("LNBC2220N1PJQQQQ", "lnbc"); !ok || m.Int64() != 222000 {
		t.Fatal("upper-case invoice")
	}
	for _, bad := range []string{"Lnbc2220n1pj", "lnbc2220n", ""} {
		if _, ok := InvoiceMsat(bad, "lnbc"); ok {
			t.Errorf("%q read", bad)
		}
	}
}

func FuzzHRP(f *testing.F) {
	f.Add("lnbc2220n", "lnbc")
	f.Add("lnbc2220000p", "lnbc")
	f.Fuzz(func(t *testing.T, hrp, network string) {
		m, ok := HRPMsat(hrp, network)
		if ok && m != nil && m.Sign() <= 0 {
			t.Fatalf("%q: non-positive amount %v", hrp, m)
		}
		_, _ = InvoiceMsat(hrp, network)
	})
}

func FuzzParseReceipt(f *testing.F) {
	v := load(f)
	o := offerOf(f, v)
	base := v.Receipts[0].Receipt
	f.Add(base.Tags[2][1], base.Tags[2][2], base.Tags[2][3], base.Tags[2][4], base.Tags[5][1])
	f.Fuzz(func(t *testing.T, id, amount, weight, minH, key string) {
		ev := nip01.Event{Kind: KindReceipt, CreatedAt: 1, Tags: [][]string{base.Tags[0], base.Tags[1], {"pay", id, amount, weight, minH}, {"n", key}}}
		if err := ev.Sign(sk(issuerSK)); err != nil {
			t.Fatal(err)
		}
		r, err := ParseReceipt(&ev, o)
		if err != nil {
			return
		}
		again := r.Event()
		if again.Tags[2][1] != id || again.Tags[2][2] != amount || again.Tags[3][1] != key {
			t.Fatalf("not canonical: %v vs %v", again.Tags, ev.Tags)
		}
		_ = Audit(o, r, nil)
	})
}
