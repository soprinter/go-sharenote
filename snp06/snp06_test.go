package snp06

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp03"
)

type step struct {
	Case  string
	Order string
	Input struct {
		Kind    string
		Now     int64
		Rumor   *nip01.Event
		Invoice string
		Order   string
		Record  string
		Reason  string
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
		Quote        nip01.Event
		Announcement nip01.Event
		Now          int64
		Network      string
		Margin       int64
		PaidBefore   bool `json:"paid_before"`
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
	vectors.Load(t, "snp06.json", &v)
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
		return map[string]any{"kind": KindQuote, "e": m.Quote.Order, "invoice": m.Quote.Invoice, "expiration": m.Quote.Expiration}
	}
	s := m.Status
	out := map[string]any{"kind": KindStatus, "e": s.Order, "state": string(s.State), "notes": append([]string{}, s.Notes...)}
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

func TestVectorsProviderScript(t *testing.T) {
	v := load(t)
	p, err := NewProvider(config(t, v))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range v.ProviderScript.Steps {
		in := s.Input
		var out []Message
		switch in.Kind {
		case "order":
			out, err = p.Receive(in.Rumor, in.Now, func(Decision) (string, error) { return in.Invoice, nil })
			if err != nil {
				t.Fatal(err)
			}
		case "paid":
			out = p.Paid(in.Order, in.Now)
		case "start":
			out = p.Start(in.Order, in.Now)
		case "mined":
			out = p.Mined(in.Order, unhex(t, in.Record), in.Now)
		case "stop":
			out = p.Stop(in.Order, Reason(in.Reason), in.Now)
		case "tick":
			out = p.Expire(in.Now)
		case "forget":
			p.Forget(in.Now)
		default:
			t.Fatal(in.Kind)
		}
		got := []any{}
		for _, m := range out {
			got = append(got, compact(m))
			r := m.Rumor()
			if r.Kind != KindQuote && r.Kind != KindStatus || r.PubKey != v.Provider {
				t.Fatal("message rumor")
			}
		}
		jsonEqual(t, s.Case, got, s.Expect)
	}
}

func TestVectorsQuotes(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	for _, c := range v.Quotes {
		_, err := CheckQuote(&c.Quote, &o, termsOf(t, c.Announcement), c.Now, c.Margin, c.Network, c.PaidBefore)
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
			again := s.Rumor()
			if again.ID != evt.ID(&c.Rumor) {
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

func TestVectorsCustomerScript(t *testing.T) {
	v := load(t)
	cs := v.CustomerScript
	recv := &MemoryReceived{}
	terms := termsOf(t, v.Announcement)
	customers := map[string]*Customer{}
	for name, r := range cs.Orders {
		o := order(t, r)
		c, err := NewCustomer(&o, terms, recv, cs.Network, cs.Margin)
		if err != nil {
			t.Fatal(err)
		}
		customers[name] = c
	}
	for _, s := range cs.Steps {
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
			c.Paid()
			got = map[string]any{"state": string(c.Phase())}
		case "status":
			res, ok := c.Status(s.Input.Rumor)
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
			got = out
		}
		jsonEqual(t, s.Case, got, s.Expect)
	}
	if n := customers["O"].Passed(); len(n) != 3 {
		t.Fatal("three notes counted for O", len(n))
	}
}

func TestVectorsDelivery(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	recv := &MemoryReceived{}
	c, err := NewChecker(&o, recv)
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
		fresh, _ := NewChecker(&o10, recv)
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
	out, err := p.Receive(&v.Order, 1731000000, func(Decision) (string, error) { return "", fail })
	if !errors.Is(err, fail) || len(out) != 0 {
		t.Fatal(err)
	}
	if _, held := p.Get(v.OrderID); held || p.Open() != 0 {
		t.Fatal("an order whose invoice failed is not held")
	}
	var d Decision
	out, err = p.Receive(&v.Order, 1731000000, func(x Decision) (string, error) { d = x; return "lnbc10n1x", nil })
	if err != nil || len(out) != 1 || out[0].Quote == nil || d.Cap.Int64() != 1 || d.Unit != "sat" || p.Open() != 1 {
		t.Fatal(err, out, d)
	}
	if e, ok := p.Get(v.OrderID); !ok || e.Quote.ID == "" || e.Paid {
		t.Fatal(e)
	}
	if out := p.Stop(v.OrderID, ReasonBusy, 1731000001); len(out) != 0 {
		t.Fatal("only stopped or unavailable stop an order")
	}
	if out := p.Stop(v.OrderID, ReasonUnavailable, 1731000001); len(out) != 1 || out[0].Status.Reason != ReasonUnavailable {
		t.Fatal(out)
	}
	if Decide(&Config{}, true, &nip01.Event{Kind: KindStatus}, 0, 0).Action != Drop {
		t.Fatal("another kind is dropped, held or not")
	}
}

func TestCustomerEdges(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	if _, err := NewCustomer(&Order{}, Terms{}, &MemoryReceived{}, "lnbc", 60); err == nil {
		t.Fatal("an order without id")
	}
	bad := o
	bad.Z = "x"
	if _, err := NewCustomer(&bad, Terms{}, &MemoryReceived{}, "lnbc", 60); err == nil {
		t.Fatal("an order without a Z-bit")
	}
	c, _ := NewCustomer(&o, termsOf(t, v.Announcement), &MemoryReceived{}, "lnbc", 60)
	c.Paid()
	if c.Phase() != Placed || c.Reason() != "" {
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
	q := Quote{Provider: v.Provider, CreatedAt: 5, Order: o.ID, Invoice: "lnbc10n1x", Expiration: 10}
	r := q.Rumor()
	if p, err := ParseQuote(&r); err != nil || p != q {
		t.Fatal(err, fmt.Sprint(p))
	}
}
