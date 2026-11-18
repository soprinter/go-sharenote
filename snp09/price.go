package snp09

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
)

// Header names.
const (
	HeaderPrice   = "Sharenote-Price"
	HeaderPayment = "Sharenote"
	HeaderError   = "Sharenote-Error"
	HeaderAuth    = "Sharenote-Auth"
	HeaderSession = "Sharenote-Session"
)

// Limits of the price fields.
const (
	DefaultSize = 256  // the largest record accepted when size is absent
	MinSize     = 256  // the smallest size a service may state
	MinAuxSize  = 2048 // the smallest size of a service pricing an -aux algorithm
	MinMax      = 16   // the smallest max a service may state
	// MaxNumber is the largest number of a price field: 2^53 − 1, which every common integer type holds exactly.
	MaxNumber = 1<<53 - 1
	// MaxSession is the largest session, in seconds: below 2^32, so it adds to a time without overflow.
	MaxSession = 1<<32 - 1
)

// Price is one accepted algorithm and the price in it.
type Price struct {
	Algorithm string
	ZBit      snp01.ZBit
}

// Service holds the fields of a price header shared by every price.
type Service struct {
	Epoch   uint32 // the epoch to mine for
	Until   uint64 // Unix time at which that epoch ends
	Period  uint64 // seconds of every epoch, at least 1
	Max     uint64 // the most notes in one call, at least 16
	Size    uint64 // the largest record in bytes, at least 256 (256 when absent)
	Keyed   bool   // calls must carry a caller proof
	Session uint64 // seconds of access one payment buys, at most MaxSession; 0 = one call
}

// Offer is a whole Sharenote-Price header: one price per accepted algorithm and the service fields.
type Offer struct {
	Prices []Price
	Service
}

// Errors of price headers.
var (
	ErrPriceSyntax   = errors.New("snp09: Sharenote-Price is not key=value fields separated by ';'")
	ErrPriceField    = errors.New("snp09: a Sharenote-Price field is missing or out of range")
	ErrPriceDisagree = errors.New("snp09: service fields differ between prices: no usable price")
	ErrPriceAuxSize  = errors.New("snp09: an -aux price needs size at least 2048")
	ErrPriceTwice    = errors.New("snp09: two prices for one algorithm")
	// ErrPriceKeyedSession is a price both keyed and with a session (P3F7-3): a session token is a bearer credential
	// that would serve calls without the caller proof keyed exists for, so the price is not usable.
	ErrPriceKeyedSession = errors.New("snp09: keyed and session together: no usable price")
)

// Price returns the price in algorithm alg.
func (o *Offer) Price(alg string) (Price, bool) {
	for _, p := range o.Prices {
		if p.Algorithm == alg {
			return p, true
		}
	}
	return Price{}, false
}

// Validate checks the offer as a service must send it: at least one price, distinct valid algorithms, the field
// ranges (numbers at most MaxNumber, session at most MaxSession), size at least 2048 when an -aux algorithm is
// priced, and never keyed together with a session (ErrPriceKeyedSession, P3F7-3).
func (o *Offer) Validate() error {
	if len(o.Prices) == 0 {
		return ErrPriceField
	}
	seen := map[string]bool{}
	for _, p := range o.Prices {
		if p.Algorithm == "" || !snp01.ValidAlgorithmID(p.Algorithm) || strings.ContainsAny(p.Algorithm, ",;=") || !p.ZBit.Valid() {
			return ErrPriceField
		}
		if seen[p.Algorithm] {
			return ErrPriceTwice
		}
		seen[p.Algorithm] = true
	}
	s := o.Service
	if s.Until > MaxNumber || s.Period < 1 || s.Period > MaxNumber || s.Max < MinMax || s.Max > MaxNumber ||
		s.Size < MinSize || s.Size > MaxNumber || s.Session > MaxSession {
		return ErrPriceField
	}
	for _, p := range o.Prices {
		if snp02.IsAux(p.Algorithm) && s.Size < MinAuxSize {
			return ErrPriceAuxSize
		}
	}
	if s.Keyed && s.Session > 0 {
		return ErrPriceKeyedSession
	}
	return nil
}

// String formats the header value: each price `g=…;z=…;epoch=…;until=…;period=…;max=…`, then size when not 256,
// keyed=1 when keyed and session when set; prices separated by `,`.
func (o *Offer) String() string {
	var b strings.Builder
	for i, p := range o.Prices {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "g=%s;z=%s;epoch=%d;until=%d;period=%d;max=%d", p.Algorithm, p.ZBit, o.Epoch, o.Until, o.Period, o.Max)
		if o.Size != DefaultSize {
			fmt.Fprintf(&b, ";size=%d", o.Size)
		}
		if o.Keyed {
			b.WriteString(";keyed=1")
		}
		if o.Session > 0 {
			fmt.Fprintf(&b, ";session=%d", o.Session)
		}
	}
	return b.String()
}

// ParsePrice parses Sharenote-Price header values — several header lines are combined as one list. Whitespace around
// `,` and `;` is ignored, empty list elements are skipped (RFC 9110 §5.6.1), fields come in any order and unknown
// keys are ignored. Every price must carry g, z and every required service field, with identical service values in
// every price; the result passes Validate.
func ParsePrice(lines ...string) (Offer, error) {
	var o Offer
	first := true
	for _, elem := range splitList(strings.Join(lines, ",")) {
		p, s, err := parseOnePrice(elem)
		if err != nil {
			return Offer{}, err
		}
		if first {
			o.Service, first = s, false
		} else if s != o.Service {
			return Offer{}, ErrPriceDisagree
		}
		o.Prices = append(o.Prices, p)
	}
	if err := o.Validate(); err != nil {
		return Offer{}, err
	}
	return o, nil
}

func parseOnePrice(elem string) (Price, Service, error) {
	var p Price
	s := Service{Size: DefaultSize}
	have := map[string]bool{}
	for _, f := range strings.Split(elem, ";") {
		f = trimOWS(f)
		if f == "" {
			continue // an empty parameter (RFC 9110 §5.6.6)
		}
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" {
			return p, s, ErrPriceSyntax
		}
		known, err := setPriceField(&p, &s, k, v)
		if !known {
			continue // unknown keys are ignored
		}
		if err != nil {
			return p, s, ErrPriceField
		}
		if have[k] {
			return p, s, ErrPriceSyntax
		}
		have[k] = true
	}
	return p, s, requirePriceFields(have)
}

// setPriceField sets field k of one price from its value v as the header writes it. It reports whether k is a
// price field; for one, a value out of its range is ErrPriceField.
func setPriceField(p *Price, s *Service, k, v string) (bool, error) {
	var err error
	switch k {
	case "g":
		p.Algorithm = v
	case "z":
		p.ZBit, err = snp01.ParseZBit(v)
	case "epoch":
		var e uint64
		e, err = decimal(v, 0, math.MaxUint32)
		s.Epoch = uint32(e)
	case "until":
		s.Until, err = decimal(v, 0, MaxNumber)
	case "period":
		s.Period, err = decimal(v, 1, MaxNumber)
	case "max":
		s.Max, err = decimal(v, MinMax, MaxNumber)
	case "size":
		s.Size, err = decimal(v, MinSize, MaxNumber)
	case "keyed":
		if v != "1" {
			err = ErrPriceField
		}
		s.Keyed = true
	case "session":
		s.Session, err = decimal(v, 1, MaxSession)
	default:
		return false, nil
	}
	if err != nil {
		return true, ErrPriceField
	}
	return true, nil
}

func requirePriceFields(have map[string]bool) error {
	for _, k := range []string{"g", "z", "epoch", "until", "period", "max"} {
		if !have[k] {
			return ErrPriceField
		}
	}
	return nil
}

func decimal(v string, lo, hi uint64) (uint64, error) {
	n, ok := evt.ParseDecimal(v)
	if !ok || n < lo || n > hi {
		return 0, ErrPriceField
	}
	return n, nil
}

// splitList splits an HTTP list on ',', trimming whitespace and skipping empty elements.
func splitList(s string) []string {
	var out []string
	for _, e := range strings.Split(s, ",") {
		if e = trimOWS(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func trimOWS(s string) string { return strings.Trim(s, " \t") }
