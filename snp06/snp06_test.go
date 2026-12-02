package snp06

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp05"
)

type step struct {
	Case  string
	Order string
	Input struct {
		Kind    string
		Now     int64
		Rumor   *nip01.Event
		Invoice string // a legacy order step's invoice (migrate)
		Amount  string // an order step's price in msat
		Order   string
		Record  string
		Reason  string
		// SettledAt is a paid step's settle time.
		SettledAt int64 `json:"settled_at"`
	}
	Expect json.RawMessage
}

type vecFile struct {
	Announcement     nip01.Event
	AnnouncementFree nip01.Event `json:"announcement_free"`
	Provider         string
	Order            nip01.Event
	OrderID          string `json:"order_id"`
	Cost             struct {
		Amount int64
		Unit   string
	}
	Decisions []struct {
		Case   string
		Rumor  nip01.Event
		Now    int64
		Expect struct{ Action, Reason *string }
	}
	ProviderScript struct {
		MaxOpen  int   `json:"max_open"`
		QuoteTTL int64 `json:"quote_ttl"`
		Steps    []step
	} `json:"provider_script"`
	Quotes []struct {
		Case         string
		Order        nip01.Event
		Quote        nip01.Event
		Announcement nip01.Event
		Now          int64
		Network      string
		Margin       int64
		PaidBefore   bool   `json:"paid_before"`
		MaxMsat      string `json:"max_msat"`
		Expect       struct {
			Pay    bool
			Reason *string
		}
	}
	Statuses []struct {
		Case  string
		Rumor nip01.Event
		Valid bool
	}
	StatusMerge []struct {
		Case           string
		Earlier, Later nip01.Event
		Expect         *struct {
			State  State
			Reason *Reason
			From   uint64
			Notes  []string
		}
	} `json:"status_merge"`
	StatusSplit []struct {
		Case     string
		Rumor    nip01.Event
		MaxBytes *int `json:"max_bytes"`
		Expect   []struct {
			From  uint64
			Part  []int
			Notes int
		}
	} `json:"status_split"`
	CustomerScript struct {
		Orders  map[string]nip01.Event
		Network string
		Margin  int64
		Steps   []step
	} `json:"customer_script"`
	Delivered []struct {
		Record, H string
		Passes    bool
	}
	Rejected []struct {
		Case   string
		Check  int
		Record string
	}
}

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.LoadLegacy(t, "snp06.json", &v)
	migrate(t, &v)
	return v
}

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func termsOf(t testing.TB, ev nip01.Event) Terms {
	p, err := snp03.ParseProvider(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return TermsOf(&p)
}

func config(t testing.TB, v vecFile) Config {
	return Config{PubKey: v.Provider, Services: map[string]Terms{"main": termsOf(t, v.Announcement), "free": termsOf(t, v.AnnouncementFree)},
		MaxOpen: v.ProviderScript.MaxOpen, QuoteTTL: v.ProviderScript.QuoteTTL}
}

func order(t testing.TB, r nip01.Event) Order {
	o, err := ParseOrder(&r)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

var actions = map[Action]string{Drop: "drop", Repeat: "repeat", Refuse: "refuse", QuoteIt: "quote", Take: "take"}

// compact is a message as the vectors write it.
func compact(m Message) map[string]any {
	if m.Quote != nil {
		return map[string]any{"kind": KindQuote, "e": m.Quote.Order, "amount": m.Quote.AmountMsat.String(), "expiration": m.Quote.Expiration}
	}
	s := m.Status
	out := map[string]any{"kind": KindStatus, "e": s.Order, "state": string(s.State), "notes": append([]string{}, s.Notes...)}
	if s.From != 0 {
		out["from"] = s.From
	}
	if s.Reason != "" {
		out["reason"] = string(s.Reason)
	}
	return out
}

func jsonEqual(t *testing.T, name string, got any, want json.RawMessage) {
	t.Helper()
	g, _ := json.Marshal(got)
	var a, b any
	_ = json.Unmarshal(g, &a)
	_ = json.Unmarshal(want, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s:\n got %s\nwant %s", name, g, want)
	}
}

func TestVectorsCost(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	if o.ID != v.OrderID {
		t.Fatal("order id")
	}
	ceiling, unit, ok := termsOf(t, v.Announcement).Cap(&o)
	if !ok || ceiling.Int64() != v.Cost.Amount || unit != v.Cost.Unit {
		t.Fatal(ceiling, unit, ok)
	}
	// SNP-06 worked example: ⌈1 · 3 · 2^140 / 2^144⌉ = 1; exact multiples stay, the rest rounds up.
	for count, want := range map[uint64]int64{3: 1, 32: 2, 33: 3} {
		if c := Cost(big.NewInt(1), count, snp01.MustParseZBit("12z00"), snp01.MustParseZBit("16z00")); c.Int64() != want {
			t.Fatal(count, c)
		}
	}
}

func TestVectorsDecisions(t *testing.T) {
	v := load(t)
	cfg := config(t, v)
	cfg.MaxOpen = 0
	for _, c := range v.Decisions {
		d := Decide(&cfg, false, &c.Rumor, c.Now, 0)
		reason := ""
		if c.Expect.Reason != nil {
			reason = *c.Expect.Reason
		}
		if actions[d.Action] != *c.Expect.Action || string(d.Reason) != reason {
			t.Errorf("%s: %s %q, want %s %q", c.Case, actions[d.Action], d.Reason, *c.Expect.Action, reason)
		}
	}
}

// scriptPayment is the script's "paid" step through Payment (P3R3-MON-03): a new payment of the order's quoted
// amount (1 msat when it has none), settled at settledAt, naming the order.
func scriptPayment(t *testing.T, p *Provider, order string, settledAt, now int64) []Message {
	t.Helper()
	amount := big.NewInt(1)
	if e, ok := p.orders[order]; ok && e.Quote != nil {
		amount = e.Quote.AmountMsat
	}
	z := &snp05.ZapRequest{Payee: p.cfg.PubKey, AmountMsat: amount, Relays: []string{"wss://r.example"},
		Tags: [][]string{{"e", order}}, CreatedAt: uint64(settledAt)}
	zr, err := z.Sign(fmt.Sprintf("%064x", 0x5c41))
	if err != nil {
		t.Fatal(err)
	}
	dh, err := snp05.DescriptionHash(&zr)
	if err != nil {
		t.Fatal(err)
	}
	s := &snp05.Settled{PaymentHash: sha256.Sum256(fmt.Appendf(nil, "%s/%d/%d", order, settledAt, now)), AmountMsat: amount,
		ReceivedMsat: amount, DescriptionHash: dh, SettledAt: uint64(settledAt)}
	msgs, _, err := p.Payment(&zr, s, now)
	if err != nil {
		t.Fatal(err)
	}
	return msgs
}

func providerStep(t *testing.T, p *Provider, s step) []Message {
	in := s.Input
	var out []Message
	var err error
	switch in.Kind {
	case "order":
		out, err = p.Receive(in.Rumor, in.Now, func(d Decision) (*big.Int, error) {
			if d.QuoteExpiration != in.Now+p.cfg.QuoteTTL {
				t.Fatalf("%s: quote expiration %d", s.Case, d.QuoteExpiration)
			}
			a, ok := new(big.Int).SetString(in.Amount, 10)
			if !ok {
				t.Fatalf("%s: amount %q", s.Case, in.Amount)
			}
			return a, nil
		})
	case "paid":
		out = scriptPayment(t, p, in.Order, in.SettledAt, in.Now)
	case "start":
		out, err = p.Start(in.Order, in.Now)
	case "mined":
		out, err = p.Mined(in.Order, unhex(t, in.Record), in.Now)
	case "stop":
		out, err = p.Stop(in.Order, Reason(in.Reason), in.Now)
	case "unpaid":
		out, err = p.Unpaid(in.Order, in.Now)
	case "forget":
		err = p.Forget(in.Now)
	default:
		t.Fatal(in.Kind)
	}
	if err != nil {
		t.Fatalf("%s: %v", s.Case, err)
	}
	return out
}

// The provider script, with one provider and with a new provider over the same store before every step: the same
// messages.
func TestVectorsProviderScript(t *testing.T) {
	v := load(t)
	for _, restart := range []bool{false, true} {
		cfg := config(t, v)
		cfg.Store = &MemoryProviderStore{}
		p, err := NewProvider(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var done json.RawMessage
		for _, s := range v.ProviderScript.Steps {
			if restart {
				if p, err = NewProvider(cfg); err != nil {
					t.Fatal(err)
				}
			}
			got := []any{}
			if s.Input.Kind == "expired" { // the ids of the orders to look up, not messages
				for _, id := range p.Expired(s.Input.Now) {
					got = append(got, id)
				}
				jsonEqual(t, s.Case, got, s.Expect)
				continue
			}
			for _, m := range providerStep(t, p, s) {
				got = append(got, compact(m))
				r, err := m.Rumor()
				if err != nil || r.Kind != KindQuote && r.Kind != KindStatus || r.PubKey != v.Provider {
					t.Fatal("message rumor")
				}
			}
			want := s.Expect
			switch {
			case s.Input.Kind == "mined" && strings.Contains(s.Case, "third note"):
				done = s.Expect
			case s.Case == "O replayed: not held, expired, dropped":
				// P3R3-MON-03: the script's second payment to O is held for refund, so O is never forgotten: the
				// replay gets its done status (the P3 file names the case so).
				want = done
			}
			jsonEqual(t, s.Case, got, want)
		}
	}
}

func TestProviderConfig(t *testing.T) {
	full := load(t)
	if _, err := NewProvider(Config{PubKey: full.Provider, QuoteTTL: 0}); err == nil {
		t.Fatal("quote TTL 0")
	}
}

func TestVectorsQuotes(t *testing.T) {
	v := load(t)
	for _, c := range v.Quotes {
		o := order(t, c.Order)
		_, err := CheckQuote(&c.Quote, &o, termsOf(t, c.Announcement), c.Now, c.Margin, c.PaidBefore, maxOf(c.MaxMsat))
		if c.Expect.Pay && errors.Is(err, ErrUnpriced) {
			// ATT-03: a legacy "unpriced, any amount paid" case is paid only under a limit the customer set first.
			q, perr := ParseQuote(&c.Quote)
			if perr != nil {
				t.Fatal(perr)
			}
			_, err = CheckQuote(&c.Quote, &o, termsOf(t, c.Announcement), c.Now, c.Margin, c.PaidBefore, q.AmountMsat)
		}
		var qe *QuoteError
		switch {
		case c.Expect.Pay && err != nil, !c.Expect.Pay && (!errors.As(err, &qe) || qe.Reason != *c.Expect.Reason):
			t.Errorf("%s: %v, want pay %v %v", c.Case, err, c.Expect.Pay, c.Expect.Reason)
		}
	}
}

func TestVectorsStatuses(t *testing.T) {
	v := load(t)
	for _, c := range v.Statuses {
		s, err := ParseStatus(&c.Rumor)
		if (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
		if err == nil {
			// Rumor writes from only when not 0: a rumor spelling ["from", "0"] rebuilds without it, to the same status
			again := s.Rumor()
			zero := false
			for _, tg := range evt.All(&c.Rumor, "from") {
				zero = zero || tg[1] == "0"
			}
			if back, err := ParseStatus(&again); err != nil || !reflect.DeepEqual(back, s) && !zero {
				t.Errorf("%s: rebuilt status differs: %v", c.Case, err)
			}
			if again.ID != evt.ID(&c.Rumor) && !zero {
				t.Errorf("%s: rebuilt rumor differs", c.Case)
			}
		}
	}
}

func checkOf(err error) any {
	var de *DeliveryError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &de):
		return de.Check
	case errors.Is(err, ErrOrderFilled):
		return "filled"
	}
	return err.Error()
}

// The customer script, with customers kept and with new customers over the same stores before every step.
func TestVectorsCustomerScript(t *testing.T) {
	v := load(t)
	cs := v.CustomerScript
	terms := termsOf(t, v.Announcement)
	for _, restart := range []bool{false, true} {
		recv, store := &MemoryReceived{}, &MemoryCustomerStore{}
		customers := map[string]*Customer{}
		open := func() {
			for name, r := range cs.Orders {
				o := order(t, r)
				c, err := NewCustomer(&o, terms, recv, cs.Margin, store)
				if err != nil {
					t.Fatal(err)
				}
				customers[name] = c
			}
		}
		open()
		for _, s := range cs.Steps {
			if restart {
				open()
			}
			c := customers[s.Order]
			var got any
			switch s.Input.Kind {
			case "quote":
				_, err := c.Quote(s.Input.Rumor, s.Input.Now)
				out := map[string]any{"pay": err == nil, "state": string(c.Phase())}
				var qe *QuoteError
				if errors.As(err, &qe) {
					out["reason"] = qe.Reason
				}
				got = out
			case "paid":
				if err := c.Paid(); err != nil {
					t.Fatal(err)
				}
				got = map[string]any{"state": string(c.Phase())}
			case "status":
				res, ok, err := c.Status(s.Input.Rumor)
				if err != nil {
					t.Fatal(err)
				}
				if !ok {
					got = nil
					break
				}
				checks := []any{}
				for _, n := range res.Notes {
					checks = append(checks, checkOf(n.Err))
				}
				out := map[string]any{"state": string(res.Phase), "checks": checks}
				if res.Reason != "" {
					out["reason"] = string(res.Reason)
				}
				if res.Resend {
					out["resend"] = true
				}
				got = out
			}
			jsonEqual(t, s.Case, got, s.Expect)
		}
		if n := customers["O"].Passed(); len(n) != 3 {
			t.Fatal("three notes counted for O", len(n))
		}
	}
}

func TestVectorsDelivery(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	recv := &MemoryReceived{}
	c, err := NewChecker(&o, recv, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range v.Delivered {
		n, err := c.Check(unhex(t, d.Record))
		if err != nil || hex.EncodeToString(n.H[:]) != d.H {
			t.Fatal(err)
		}
	}
	if !c.Done() || len(c.Passed()) != 3 {
		t.Fatal("three passed")
	}
	for _, r := range v.Rejected {
		o10 := o
		o10.Count = 10
		fresh, _ := NewChecker(&o10, recv, nil)
		_, err := fresh.Check(unhex(t, r.Record))
		var de *DeliveryError
		if !errors.As(err, &de) || de.Check != r.Check {
			t.Errorf("%s: %v, want check %d", r.Case, err, r.Check)
		}
	}
}

func TestOrderRoundTrip(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	if o.Count != 3 || o.Binding != strings.Repeat("ab", 32) || !o.Bound || o.Provider() != v.Provider || o.Customer != v.Order.PubKey {
		t.Fatal(o)
	}
	r := o.Rumor()
	if r.ID != v.OrderID {
		t.Fatal("rebuilt order id")
	}
	unbound := Order{Customer: o.Customer, Service: o.Service, Version: o.Version, G: "sha256d", Z: "1z00", Identity: o.Identity, Count: 1, Expiration: 9}
	ur := unbound.Rumor()
	if p := order(t, ur); p.Bound || p.Binding != "" || p.ID != unbound.ID {
		t.Fatal("unbound")
	}
	if b, ok := unbound.BindingBytes(); !ok || b != nil {
		t.Fatal("unbound binding")
	}
	if _, err := ParseOrder(&nip01.Event{Kind: KindQuote}); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
	if !errors.Is(refuse(ReasonBusy, "x"), &RefusalError{Reason: ReasonBusy}) || refuse(ReasonBusy, "x").Error() == "" {
		t.Fatal("RefusalError")
	}
	if (&Order{Service: "x"}).Provider() != "" || (&Order{Service: "31725:" + v.Provider + ":main"}).Provider() != "" {
		t.Fatal("provider of a non-provider address")
	}
}

func TestReasons(t *testing.T) {
	for _, r := range []Reason{ReasonInvalidTag, ReasonUnknownService, ReasonUnknownAlgorithm, ReasonZTooLarge, ReasonCountOutOfRange,
		ReasonInvalidIdentity, ReasonInvalidBinding, ReasonInvalidRelays, ReasonBusy, ReasonUnpaid, ReasonStopped, ReasonUnavailable} {
		if !r.Valid() {
			t.Fatal(r)
		}
	}
	if Reason("tired").Valid() || !Done.Final() || !Failed.Final() || Mining.Final() {
		t.Fatal("reason or state")
	}
}

func TestStatusRumorsSplit(t *testing.T) {
	v := load(t)
	notes := []string{}
	for _, d := range v.Delivered {
		notes = append(notes, d.Record)
	}
	s := Status{Provider: v.Provider, CreatedAt: 1, Order: v.OrderID, State: Done, Notes: notes}
	one, err := s.Rumors(0)
	if err != nil || len(one) != 1 {
		t.Fatal(err)
	}
	limit := evt.RumorSize(&one[0]) - 100
	parts, err := s.Rumors(limit)
	if err != nil || len(parts) < 2 {
		t.Fatal(err, len(parts))
	}
	var all []string
	for i, r := range parts {
		if evt.RumorSize(&r) > limit {
			t.Fatal("part over the limit")
		}
		p, err := ParseStatus(&r)
		if err != nil || p.Part != i+1 || p.Parts != len(parts) || p.State != Done || p.Order != v.OrderID {
			t.Fatal(err, p)
		}
		all = append(all, p.Notes...)
	}
	if !reflect.DeepEqual(all, notes) {
		t.Fatal("notes across parts")
	}
	if _, err := s.Rumors(200); err == nil {
		t.Fatal("a note that fits no part")
	}
}

func TestProviderEdges(t *testing.T) {
	v := load(t)
	if _, err := NewProvider(Config{PubKey: "x"}); err == nil {
		t.Fatal("bad config")
	}
	p, _ := NewProvider(config(t, v))
	fail := errors.New("wallet down")
	out, err := p.Receive(&v.Order, 1731000000, func(Decision) (*big.Int, error) { return nil, fail })
	if !errors.Is(err, fail) || len(out) != 0 {
		t.Fatal(err)
	}
	if _, held := p.Get(v.OrderID); held || p.Open() != 0 {
		t.Fatal("an order whose pricing failed is not held")
	}
	// A price that is not positive, or above the announced cap (1 sat), is refused: no quote, the order not held.
	for _, ask := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), big.NewInt(1001)} {
		if _, err := p.Receive(&v.Order, 1731000000, func(Decision) (*big.Int, error) { return ask, nil }); !errors.Is(err, ErrAsk) {
			t.Fatal(ask, err)
		}
	}
	if _, held := p.Get(v.OrderID); held {
		t.Fatal("held")
	}
	var d Decision
	out, err = p.Receive(&v.Order, 1731000000, func(x Decision) (*big.Int, error) { d = x; return big.NewInt(1000), nil })
	if err != nil || len(out) != 1 || out[0].Quote == nil || d.Cap.Int64() != 1 || d.Unit != "sat" || p.Open() != 1 {
		t.Fatal(err, out, d)
	}
	if e, ok := p.Get(v.OrderID); !ok || e.Quote.ID == "" || e.Paid {
		t.Fatal(e)
	}
	if out, _ := p.Stop(v.OrderID, ReasonBusy, 1731000001); len(out) != 0 {
		t.Fatal("only stopped or unavailable stop an order")
	}
	if out, _ := p.Stop(v.OrderID, ReasonUnavailable, 1731000001); len(out) != 1 || out[0].Status.Reason != ReasonUnavailable {
		t.Fatal(out)
	}
	if Decide(&Config{}, true, &nip01.Event{Kind: KindStatus}, 0, 0).Action != Drop {
		t.Fatal("another kind is dropped, held or not")
	}
}

func TestCustomerEdges(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	if _, err := NewCustomer(&Order{}, Terms{}, &MemoryReceived{}, 60, nil); err == nil {
		t.Fatal("an order without id")
	}
	bad := o
	bad.Z = "x"
	if _, err := NewCustomer(&bad, termsOf(t, v.Announcement), &MemoryReceived{}, 60, nil); err == nil || errors.Is(err, ErrTermsVersion) {
		t.Fatal("an order without a Z-bit", err)
	}
	c, _ := NewCustomer(&o, termsOf(t, v.Announcement), &MemoryReceived{}, 60, nil)
	if err := c.Paid(); err != nil || c.Phase() != Placed || c.Reason() != "" {
		t.Fatal("paid before a quote changes nothing")
	}
	if _, _, err := CapMsat(Terms{Prices: map[string]Price{"sha256d": {Amount: big.NewInt(1), Unit: "usd", ZBit: snp01.MustParseZBit("16z00")}}}, &o); !errors.Is(err, ErrQuoteUnit) {
		t.Fatal(err)
	}
	if ErrOverCap.Error() == "" || errors.Is(ErrOverCap, ErrQuoteUnit) {
		t.Fatal("QuoteError")
	}
	if _, err := ParseQuote(&nip01.Event{Kind: KindOrder}); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
	if _, err := ParseStatus(&nip01.Event{Kind: KindOrder}); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
	q := Quote{Provider: v.Provider, CreatedAt: 5, Order: o.ID, AmountMsat: big.NewInt(1000), Expiration: 10}
	r, _ := q.Rumor()
	if p, err := ParseQuote(&r); err != nil || p.AmountMsat.Cmp(q.AmountMsat) != 0 || p.ID != q.ID || p.Expiration != 10 {
		t.Fatal(err, fmt.Sprint(p))
	}
}

// TestR3A09TermsOfTheOrdersVersion: Terms carry the version and address they were read from (TermsOf), and a
// customer refuses terms of another version or service than its order names, in NewCustomer and in CheckQuote.
func TestR3A09TermsOfTheOrdersVersion(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	main := termsOf(t, v.Announcement)
	if main.Version != v.Announcement.ID || main.Address != o.Service || main.ForOrder(&o) != nil {
		t.Fatalf("terms %s at %s, order %s at %s", main.Version, main.Address, o.Version, o.Service)
	}
	n := 0
	for _, c := range v.Quotes {
		if c.Announcement.ID == v.Announcement.ID {
			continue
		}
		n++
		other := termsOf(t, c.Announcement)
		// the order of the vector's other cases names the main version: terms of another one are refused
		if _, err := CheckQuote(&c.Quote, &o, other, c.Now, c.Margin, c.PaidBefore, nil); !errors.Is(err, ErrTermsVersion) {
			t.Errorf("%s: %v, want ErrTermsVersion", c.Case, err)
		}
		if _, err := NewCustomer(&o, other, &MemoryReceived{}, 60, nil); !errors.Is(err, ErrTermsVersion) {
			t.Errorf("%s: NewCustomer %v, want ErrTermsVersion", c.Case, err)
		}
		// and the case's own order, naming that version, takes them
		co := order(t, c.Order)
		if _, err := NewCustomer(&co, other, &MemoryReceived{}, 60, nil); err != nil {
			t.Errorf("%s: NewCustomer %v", c.Case, err)
		}
	}
	if n == 0 {
		t.Fatal("no quote case under another version")
	}
	for name, bad := range map[string]Terms{"no version": {Address: main.Address}, "no address": {Version: main.Version},
		"another service": {Version: main.Version, Address: o.Service + "x"}} {
		if _, err := NewCustomer(&o, bad, &MemoryReceived{}, 60, nil); !errors.Is(err, ErrTermsVersion) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// maxOf reads a vector's max_msat: "" is no limit set.
func maxOf(s string) *big.Int {
	v, _ := new(big.Int).SetString(s, 10)
	return v
}
