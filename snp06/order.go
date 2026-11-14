package snp06

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// MaxBinding is the largest binding an order may ask for, in bytes.
const MaxBinding = 1024

// The 400 error codes of SNP-06 §Ordering.
const (
	CodeUnknownAlgorithm = "unknown-algorithm"
	CodeZTooLarge        = "z-too-large"
	CodeCountOutOfRange  = "count-out-of-range"
	CodeInvalidIdentity  = "invalid-identity"
	CodeInvalidBinding   = "invalid-binding"
	CodeInvalidRelays    = "invalid-relays"
	CodeQuoteMismatch    = "quote-mismatch"
	CodeUnknownQuote     = "unknown-quote"
)

// Price is an announcement's `price` tag: Amount of Unit buys one note of ZBit in its algorithm.
type Price struct {
	Amount *big.Int
	Unit   string
	ZBit   snp01.ZBit
}

// Terms are what a provider announces (SNP-03 kind:31724): the largest Z-bit per algorithm (`g`), the most notes
// per order (`max`) and, optionally, a price per algorithm.
type Terms struct {
	Largest map[string]snp01.ZBit
	Max     uint64
	Prices  map[string]Price
}

// Order is the JSON body of `POST <url>/orders`.
type Order struct {
	G        string   `json:"g"`
	Z        string   `json:"z"`
	Identity string   `json:"identity"`
	Binding  string   `json:"binding"`
	Count    uint64   `json:"count"`
	Relays   []string `json:"relays,omitempty"`
	Quote    string   `json:"quote,omitempty"`
}

// RequestError is a `400` answer: a reason and, optionally, one of the Code constants.
type RequestError struct {
	Reason string `json:"error"`
	Code   string `json:"code,omitempty"`
}

func (e *RequestError) Error() string {
	if e.Code == "" {
		return "snp06: " + e.Reason
	}
	return fmt.Sprintf("snp06: %s (%s)", e.Reason, e.Code)
}

// Is matches by code, so errors.Is(err, &RequestError{Code: CodeZTooLarge}) works.
func (e *RequestError) Is(target error) bool {
	t, ok := target.(*RequestError)
	return ok && t.Code == e.Code
}

func reqErr(code, format string, a ...any) *RequestError {
	return &RequestError{Reason: fmt.Sprintf(format, a...), Code: code}
}

// ErrOrderJSON is returned by ParseOrder for a body that is not an order object.
var ErrOrderJSON = errors.New("snp06: order body is not the order JSON object")

// ParseOrder decodes an order body; count must be a JSON integer. Unknown fields are refused.
func ParseOrder(body []byte) (Order, error) {
	var o Order
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil || d.More() {
		return Order{}, ErrOrderJSON
	}
	return o, nil
}

// ZBit returns the order's parsed Z-bit.
func (o *Order) ZBit() (snp01.ZBit, error) { return snp01.ParseZBit(o.Z) }

// IdentityKey returns the order's identity as 32 bytes.
func (o *Order) IdentityKey() ([32]byte, bool) {
	var k [32]byte
	if !evt.IsHex64(o.Identity) {
		return k, false
	}
	hex.Decode(k[:], []byte(o.Identity))
	return k, snp01.ValidIdentity(k[:])
}

// BindingBytes returns the order's binding.
func (o *Order) BindingBytes() ([]byte, bool) {
	if !evt.IsLowerHex(o.Binding) || len(o.Binding) > 2*MaxBinding {
		return nil, false
	}
	b, _ := hex.DecodeString(o.Binding)
	return b, true
}

// Validate checks the order against the provider's terms, as a provider does before answering `202` or `402`. The
// error is a *RequestError carrying the matching 400 code; a `z` that is not a canonical Z-bit has no code.
func (o *Order) Validate(t Terms) error {
	largest, ok := t.Largest[o.G]
	if !ok {
		return reqErr(CodeUnknownAlgorithm, "algorithm %q is not announced", o.G)
	}
	z, err := o.ZBit()
	if err != nil {
		return reqErr("", "z %q is not a Z-bit", o.Z)
	}
	if z.Cmp(largest) > 0 {
		return reqErr(CodeZTooLarge, "z %s is larger than the announced %s", z, largest)
	}
	if o.Count < 1 || o.Count > t.Max {
		return reqErr(CodeCountOutOfRange, "count %d is not in 1..%d", o.Count, t.Max)
	}
	if _, ok := o.IdentityKey(); !ok {
		return reqErr(CodeInvalidIdentity, "identity is not a BIP-340 x-only key in 64 lowercase hex")
	}
	if _, ok := o.BindingBytes(); !ok {
		return reqErr(CodeInvalidBinding, "binding is not lowercase hex of even length, at most %d bytes", MaxBinding)
	}
	for _, r := range o.Relays {
		if !evt.IsWSS(r) {
			return reqErr(CodeInvalidRelays, "relay %q is not a wss:// URL", r)
		}
	}
	return nil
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

// Cap returns the cost cap of the order under the terms, and false when the terms carry no price for its algorithm
// (the price is then whatever the provider asks) or the order's z is not a Z-bit.
func (t Terms) Cap(o *Order) (*big.Int, string, bool) {
	p, ok := t.Prices[o.G]
	z, err := o.ZBit()
	if !ok || err != nil || p.Amount == nil {
		return nil, "", false
	}
	return Cost(p.Amount, o.Count, z, p.ZBit), p.Unit, true
}

// Scope is what a quote covers (SNP-06 §Paying step 2): the ordering key and the order's g, z, identity, binding,
// count and relays — an absent relays equal to []. Two requests carry the same quote validly only with equal scopes.
type Scope struct {
	Key      string
	G        string
	Z        string
	Identity string
	Binding  string
	Count    uint64
	Relays   string // the relays, in order, each followed by "\n"
}

// Scope returns the order's quote scope for the ordering key (the NIP-98 signer).
func (o *Order) Scope(orderingKey string) Scope {
	var rs strings.Builder
	for _, r := range o.Relays {
		rs.WriteString(r)
		rs.WriteByte('\n')
	}
	return Scope{Key: orderingKey, G: o.G, Z: o.Z, Identity: o.Identity, Binding: o.Binding, Count: o.Count, Relays: rs.String()}
}
