package snp06

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp03"
)

// The SNP-06 rumor kinds, each sent gift-wrapped (NIP-59) to the recipient's kind:10050 inbox relays.
const (
	KindOrder  = 1724 // customer → provider
	KindQuote  = 1725 // provider → customer
	KindStatus = 1731 // provider → customer
)

// MaxBinding is the largest binding an order may ask for, in bytes.
const MaxBinding = 1024

// MaxRelays is the most relay tags an order may carry (SNP-06 §The order, check 8), as for an SNP-03 Pay
// announcement and an SNP-04 offer.
const MaxRelays = snp03.MaxRelays

// RefusedKeep is how long, at most, a provider keeps an order it refused: 10 minutes, or until its expiration.
const RefusedKeep = 600

// MaxNumber is the largest count or expiration: 2^53 − 1, exact in every common integer type.
const MaxNumber = 1<<53 - 1

// Reason is the reason of a failed status (SNP-06 §Statuses): one of the order refusals, in the order the provider
// checks them, or unpaid, stopped, unavailable.
type Reason string

// The reasons.
const (
	ReasonInvalidTag       Reason = "invalid-tag"
	ReasonUnknownService   Reason = "unknown-service"
	ReasonUnknownAlgorithm Reason = "unknown-algorithm"
	ReasonZTooLarge        Reason = "z-too-large"
	ReasonCountOutOfRange  Reason = "count-out-of-range"
	ReasonInvalidIdentity  Reason = "invalid-identity"
	ReasonInvalidBinding   Reason = "invalid-binding"
	ReasonInvalidRelays    Reason = "invalid-relays"
	ReasonOverLimit        Reason = "over-limit"
	ReasonBusy             Reason = "busy"
	ReasonUnpaid           Reason = "unpaid"
	ReasonStopped          Reason = "stopped"
	ReasonUnavailable      Reason = "unavailable"
)

// Valid reports whether r is a reason SNP-06 defines.
func (r Reason) Valid() bool {
	switch r {
	case ReasonInvalidTag, ReasonUnknownService, ReasonUnknownAlgorithm, ReasonZTooLarge, ReasonCountOutOfRange,
		ReasonInvalidIdentity, ReasonInvalidBinding, ReasonInvalidRelays, ReasonOverLimit, ReasonBusy, ReasonUnpaid, ReasonStopped,
		ReasonUnavailable:
		return true
	}
	return false
}

// Price is an announcement's `price` tag: Amount of Unit buys one note of ZBit in its algorithm.
type Price struct {
	Amount *big.Int
	Unit   string
	ZBit   snp01.ZBit
}

// Terms are what a provider announces for one service (SNP-03 kind:31724): the largest Z-bit per algorithm (`g`),
// the most notes per order (`max`), how far ahead of its receipt an order may expire (`horizon`, seconds; 0 means
// snp03.DefaultHorizon) and, optionally, a price per algorithm.
type Terms struct {
	// Version is the id of the announcement version the terms are read from, and Address its address
	// (31724:<provider>:<d>); TermsOf sets both. An order relies on one version, its e and a: a customer checks its
	// quotes against that version's terms only, so NewCustomer and CheckQuote refuse terms of another (ForOrder).
	Version string
	Address string
	Largest map[string]snp01.ZBit
	Max     uint64
	Horizon uint64
	Prices  map[string]Price
}

// HorizonSeconds is the terms' horizon, snp03.DefaultHorizon when unset.
func (t Terms) HorizonSeconds() uint64 {
	if t.Horizon == 0 {
		return snp03.DefaultHorizon
	}
	return t.Horizon
}

// ErrTermsVersion is returned for terms that are not those of the announcement version an order names (its e and
// a): a customer would otherwise check a quote against a price the order never relied on.
var ErrTermsVersion = errors.New("snp06: the terms are not those of the announcement version the order names")

// ForOrder returns ErrTermsVersion unless the terms are those of the announcement version o names: Version is o's e
// and Address its a.
func (t Terms) ForOrder(o *Order) error {
	if t.Version != o.Version || t.Address != o.Service {
		return fmt.Errorf("%w: terms of %s at %s, the order names %s at %s", ErrTermsVersion, t.Version, t.Address, o.Version, o.Service)
	}
	return nil
}

// TermsOf returns the terms of a parsed provider announcement (ParseProvider), with its version and address.
func TermsOf(p *snp03.Provider) Terms {
	t := Terms{Version: p.ID, Address: p.Address().String(), Largest: map[string]snp01.ZBit{}, Max: p.MaxNotes, Horizon: p.Horizon,
		Prices: map[string]Price{}}
	for _, m := range p.Mined {
		t.Largest[m.Algorithm] = m.Largest
	}
	for _, pr := range p.Prices {
		a, _ := evt.ParseBig(pr.Amount, evt.MaxDigits) // ParseProvider: IsDecimal, at most 20 digits
		t.Prices[pr.Algorithm] = Price{Amount: a, Unit: pr.Unit, ZBit: pr.ZBit}
	}
	return t
}

// Cost is the most an order of count notes of Z-bit z may cost under a price of amount per note of priceZ:
// ⌈amount · count · w(z) / w(priceZ)⌉, exactly.
func Cost(amount *big.Int, count uint64, z, priceZ snp01.ZBit) *big.Int {
	n := new(big.Int).Mul(amount, new(big.Int).SetUint64(count))
	n.Mul(n, z.Weight())
	d := priceZ.Weight()
	q, r := new(big.Int).QuoRem(n, d, new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q
}

// Cap returns the cost cap of the order under the terms, in the price's unit, and false when the terms carry no
// price for its algorithm (the price is then whatever the provider's invoice asks) or the order's z is not a Z-bit.
func (t Terms) Cap(o *Order) (*big.Int, string, bool) {
	p, ok := t.Prices[o.G]
	z, err := o.ZBit()
	if !ok || err != nil || p.Amount == nil {
		return nil, "", false
	}
	return Cost(p.Amount, o.Count, z, p.ZBit), p.Unit, true
}

// Order is one order: a kind:1724 rumor from the ordering key (Customer) to the provider of Service.
type Order struct {
	ID        string // the rumor id, set by ParseOrder and Rumor: it names the order, its quote and statuses
	Customer  string // the ordering key, the rumor's pubkey
	CreatedAt uint64
	// Service is the address of the provider announcement ordered from, 31724:<provider>:<d>.
	Service string
	// Version is the id of the announcement version the customer relies on.
	Version  string
	G        string
	Z        string
	Identity string
	// Binding is lowercase hex; "" for unbound notes (no b tag).
	Binding string
	// Bound is set by ParseOrder when the rumor has a b tag, even an empty one (which Validate refuses); Rumor
	// writes b when Bound or Binding is not "".
	Bound      bool
	Count      uint64
	Relays     []string
	Expiration int64
}

// Rumor returns the order's kind:1724 rumor, its ID computed (and set on o).
func (o *Order) Rumor() nip01.Event {
	tags := [][]string{{"a", o.Service}, {"e", o.Version}, {"g", o.G}, {"z", o.Z}, {"identity", o.Identity}}
	if o.Bound || o.Binding != "" {
		tags = append(tags, []string{"b", o.Binding})
	}
	tags = append(tags, []string{"count", strconv.FormatUint(o.Count, 10)})
	for _, r := range o.Relays {
		tags = append(tags, []string{"relay", r})
	}
	tags = append(tags, []string{"expiration", strconv.FormatInt(o.Expiration, 10)})
	r := nip01.Event{PubKey: o.Customer, CreatedAt: o.CreatedAt, Kind: KindOrder, Tags: tags, Content: ""}
	r.ID = evt.ID(&r)
	o.ID = r.ID
	return r
}

// Provider returns the provider key of the order's service, or "" when Service is not a provider address.
func (o *Order) Provider() string {
	a, err := snp03.ParseAddress(o.Service)
	if err != nil || a.Kind != snp03.KindProvider {
		return ""
	}
	return a.PubKey
}

// ZBit returns the order's parsed Z-bit.
func (o *Order) ZBit() (snp01.ZBit, error) { return snp01.ParseZBit(o.Z) }

// IdentityKey returns the order's identity as 32 bytes.
func (o *Order) IdentityKey() ([32]byte, bool) {
	k, ok := evt.ParseHex32(o.Identity)
	if !ok {
		return k, false
	}
	return k, snp01.ValidIdentity(k[:])
}

// BindingBytes returns the order's binding: nil for an unbound order, else 1 to MaxBinding bytes.
func (o *Order) BindingBytes() ([]byte, bool) {
	if o.Binding == "" {
		return nil, !o.Bound
	}
	if !evt.IsLowerHex(o.Binding) || len(o.Binding) > 2*MaxBinding {
		return nil, false
	}
	b, _ := hex.DecodeString(o.Binding)
	return b, true
}

// Errors of ParseOrder and ParseExpiration.
var (
	ErrKind = errors.New("snp06: not a rumor of this kind")
	// ErrCreatedAt is a rumor whose created_at is above 2^53 − 1 (created-at-range): not a valid rumor of any kind.
	ErrCreatedAt = evt.ErrCreatedAt
	// ErrExpiration is an order without exactly one valid expiration: it is dropped without answer.
	ErrExpiration = errors.New("snp06: not exactly one expiration, a decimal of at most 2^53 - 1")
)

// RefusalError is an order the provider refuses, answered with a failed status carrying Reason.
type RefusalError struct {
	Reason Reason
	Detail string
}

func (e *RefusalError) Error() string { return fmt.Sprintf("snp06: %s: %s", e.Reason, e.Detail) }

// Is matches by reason, so errors.Is(err, &RefusalError{Reason: ReasonBusy}) works.
func (e *RefusalError) Is(target error) bool {
	t, ok := target.(*RefusalError)
	return ok && t.Reason == e.Reason
}

func refuse(r Reason, format string, a ...any) *RefusalError {
	return &RefusalError{Reason: r, Detail: fmt.Sprintf(format, a...)}
}

// ParseNumber reads a count or expiration value: a decimal without leading zeros, at most MaxNumber.
func ParseNumber(v string) (uint64, bool) {
	n, ok := evt.ParseDecimal(v)
	return n, ok && n <= MaxNumber
}

// Expiration reads a rumor's expiration: exactly one tag, a decimal of at most MaxNumber; else ErrExpiration.
func Expiration(r *nip01.Event) (int64, error) {
	ts := evt.All(r, "expiration")
	if len(ts) != 1 || len(ts[0]) < 2 {
		return 0, ErrExpiration
	}
	n, ok := ParseNumber(ts[0][1])
	if !ok {
		return 0, ErrExpiration
	}
	return int64(n), nil
}

func oneValue(r *nip01.Event, name string) (string, bool) {
	ts := evt.All(r, name)
	if len(ts) != 1 || len(ts[0]) < 2 {
		return "", false
	}
	return ts[0][1], true
}

// ParseOrder reads a kind:1724 rumor's tags (SNP-06 §The order, check 1): ErrKind for another kind, ErrExpiration
// without exactly one valid expiration (the order is dropped), and a *RefusalError invalid-tag unless it has
// exactly one each of a, e, g, z, identity and count, at most one b, each with a value, e 64 lowercase hex, z a
// Z-bit and count a decimal of at most 2^53 − 1. The other tags are read as given; Validate checks them.
func ParseOrder(r *nip01.Event) (Order, error) {
	if r.Kind != KindOrder {
		return Order{}, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return Order{}, ErrCreatedAt
	}
	exp, err := Expiration(r)
	if err != nil {
		return Order{}, err
	}
	o := Order{ID: evt.ID(r), Customer: r.PubKey, CreatedAt: r.CreatedAt, Expiration: exp}
	vals := map[string]*string{"a": &o.Service, "e": &o.Version, "g": &o.G, "z": &o.Z, "identity": &o.Identity}
	for _, k := range []string{"a", "e", "g", "z", "identity"} {
		v, ok := oneValue(r, k)
		if !ok {
			return Order{}, refuse(ReasonInvalidTag, "not exactly one %s with a value", k)
		}
		*vals[k] = v
	}
	count, ok := oneValue(r, "count")
	if !ok {
		return Order{}, refuse(ReasonInvalidTag, "not exactly one count with a value")
	}
	bs := evt.All(r, "b")
	if len(bs) > 1 || len(bs) == 1 && len(bs[0]) < 2 {
		return Order{}, refuse(ReasonInvalidTag, "more than one b, or b without a value")
	}
	if len(bs) == 1 {
		o.Binding, o.Bound = bs[0][1], true
	}
	if !evt.IsHex64(o.Version) {
		return Order{}, refuse(ReasonInvalidTag, "e is not 64 lowercase hex")
	}
	if _, err := o.ZBit(); err != nil {
		return Order{}, refuse(ReasonInvalidTag, "z %q is not a Z-bit", o.Z)
	}
	if o.Count, ok = ParseNumber(count); !ok {
		return Order{}, refuse(ReasonInvalidTag, "count %q is not a decimal of at most 2^53 - 1", count)
	}
	for _, t := range evt.All(r, "relay") {
		if len(t) < 2 {
			o.Relays = append(o.Relays, "")
			continue
		}
		o.Relays = append(o.Relays, t[1])
	}
	return o, nil
}

// Validate runs checks 2–8 of SNP-06 §The order for the provider key provider running services (by d, the live
// ones only): the order's service, algorithm, Z-bit, count, identity, binding and relays, in that order. The error
// is a *RefusalError.
func (o *Order) Validate(provider string, services map[string]Terms) error {
	a, err := snp03.ParseAddress(o.Service)
	if err != nil || a.Kind != snp03.KindProvider || a.PubKey != provider {
		return refuse(ReasonUnknownService, "%q is not a service of this provider", o.Service)
	}
	t, ok := services[a.D]
	if !ok {
		return refuse(ReasonUnknownService, "service %q is not run", a.D)
	}
	return o.ValidateTerms(t)
}

// ValidateTerms runs checks 3–8 of SNP-06 §The order against one service's terms. Check 9 (the horizon) needs the
// time the order is received: CheckHorizon.
func (o *Order) ValidateTerms(t Terms) error {
	largest, ok := t.Largest[o.G]
	if !ok {
		return refuse(ReasonUnknownAlgorithm, "algorithm %q is not announced", o.G)
	}
	z, err := o.ZBit()
	if err != nil {
		return refuse(ReasonInvalidTag, "z %q is not a Z-bit", o.Z)
	}
	if z.Cmp(largest) > 0 {
		return refuse(ReasonZTooLarge, "z %s is larger than the announced %s", z, largest)
	}
	if o.Count < 1 || o.Count > t.Max {
		return refuse(ReasonCountOutOfRange, "count %d is not in 1..%d", o.Count, t.Max)
	}
	if _, ok := o.IdentityKey(); !ok {
		return refuse(ReasonInvalidIdentity, "identity is not a BIP-340 x-only key in 64 lowercase hex")
	}
	if _, ok := o.BindingBytes(); !ok {
		return refuse(ReasonInvalidBinding, "binding is not lowercase hex of even length, 1 to %d bytes", MaxBinding)
	}
	if len(o.Relays) > MaxRelays {
		return refuse(ReasonInvalidRelays, "%d relay tags, at most %d", len(o.Relays), MaxRelays)
	}
	for _, r := range o.Relays {
		if !evt.IsWSS(r) {
			return refuse(ReasonInvalidRelays, "relay %q is not a wss:// URL", r)
		}
	}
	return nil
}

// CheckHorizon is check 9 of SNP-06 §The order: the order's expiration is at most the terms' horizon after now, the
// time the provider receives it; else a *RefusalError over-limit.
func (o *Order) CheckHorizon(t Terms, now int64) error {
	if o.Expiration-now > int64(t.HorizonSeconds()) {
		return refuse(ReasonOverLimit, "expiration %d is more than %d s after %d", o.Expiration, t.HorizonSeconds(), now)
	}
	return nil
}
