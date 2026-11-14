package snp09

import (
	"encoding/json"
	"errors"
)

// MCP constants.
const (
	MCPCode    = 402
	MCPMessage = "Payment Required"
	MCPMetaKey = "sharenote" // params._meta.sharenote: an array of lowercase hex records
)

// MCPPrice is one entry of data.prices: the §Price fields except keyed and session.
type MCPPrice struct {
	G      string `json:"g"`
	Z      string `json:"z"`
	Epoch  uint32 `json:"epoch"`
	Until  uint64 `json:"until"`
	Period uint64 `json:"period"`
	Max    uint64 `json:"max"`
	Size   uint64 `json:"size,omitempty"` // omitted when 256
}

// MCPData is the JSON-RPC error's data.
type MCPData struct {
	Origin string     `json:"origin"`
	Prices []MCPPrice `json:"prices"`
	Error  string     `json:"error,omitempty"`
}

// MCPError is the JSON-RPC error of an unpaid or refused MCP call.
type MCPError struct {
	Code    int     `json:"code"`
	Message string  `json:"message"`
	Data    MCPData `json:"data"`
}

// NewMCPError returns the 402 JSON-RPC error for origin and offer; reason, when set, is a refusal's Sharenote-Error
// value.
func NewMCPError(origin string, o *Offer, reason string) MCPError {
	e := MCPError{Code: MCPCode, Message: MCPMessage, Data: MCPData{Origin: origin, Error: reason}}
	for _, p := range o.Prices {
		mp := MCPPrice{G: p.Algorithm, Z: p.ZBit.String(), Epoch: o.Epoch, Until: o.Until, Period: o.Period, Max: o.Max}
		if o.Size != DefaultSize {
			mp.Size = o.Size
		}
		e.Data.Prices = append(e.Data.Prices, mp)
	}
	return e
}

// MCP constants of a service with no price (SNP-09 §Epochs).
const (
	MCPNoPriceCode    = 503
	MCPNoPriceMessage = "Service Unavailable"
)

// MCPNoPrice is the JSON-RPC error of a service with no price: code and message, without data.
type MCPNoPrice struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewMCPNoPrice returns the 503 JSON-RPC error of a service with no price (ErrNoPrice).
func NewMCPNoPrice() MCPNoPrice { return MCPNoPrice{Code: MCPNoPriceCode, Message: MCPNoPriceMessage} }

// ErrMCPError is returned for a JSON-RPC error that is not a usable SNP-09 402.
var ErrMCPError = errors.New("snp09: not an SNP-09 402 JSON-RPC error")

// reasons are the Sharenote-Error values, the only ones data.error may carry.
var reasons = map[string]bool{ReasonCount: true, ReasonSize: true, ReasonProof: true, ReasonBinding: true,
	ReasonAlgorithm: true, ReasonDuplicate: true, ReasonSpent: true, ReasonAmount: true, ReasonCaller: true,
	ReasonSession: true}

// ParseMCPError reads the JSON-RPC error as sent and returns it with its offer (keyed and session are HTTP-only, so
// false and 0). An error whose code is 503 gives ErrNoPrice: the service has no price, so the client does not pay.
//
// Its numbers, code included, count only as JSON integers in digits — 7, never 7.0, 7e0 or -0 — and go through
// the header's number rule as written (SNP-09 §MCP): a code written otherwise is neither 402 nor 503. Keys match
// exactly; a price field that is absent, null or of another type leaves no usable price, and data.error, when
// present, is a Sharenote-Error value.
func ParseMCPError(b []byte) (MCPError, Offer, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(b, &top) != nil {
		return MCPError{}, Offer{}, ErrMCPError
	}
	switch string(top["code"]) {
	case "503":
		return MCPError{}, Offer{}, ErrNoPrice
	case "402":
	default:
		return MCPError{}, Offer{}, ErrMCPError
	}
	data, ok := jsonObject(top["data"])
	if !ok {
		return MCPError{}, Offer{}, ErrMCPError
	}
	e := MCPError{Code: MCPCode}
	e.Message, _ = jsonString(top["message"])
	if e.Data.Origin, ok = jsonString(data["origin"]); !ok {
		return MCPError{}, Offer{}, ErrMCPError
	}
	if raw, present := data["error"]; present {
		if e.Data.Error, ok = jsonString(raw); !ok || !reasons[e.Data.Error] {
			return MCPError{}, Offer{}, ErrMCPError
		}
	}
	var prices []json.RawMessage
	if raw := data["prices"]; len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &prices) != nil {
		return MCPError{}, Offer{}, ErrMCPError
	}
	var o Offer
	for i, raw := range prices {
		p, s, err := mcpPrice(raw)
		if err != nil {
			return MCPError{}, Offer{}, err
		}
		if i == 0 {
			o.Service = s
		} else if s != o.Service {
			return MCPError{}, Offer{}, ErrPriceDisagree
		}
		o.Prices = append(o.Prices, p)
		mp := MCPPrice{G: p.Algorithm, Z: p.ZBit.String(), Epoch: s.Epoch, Until: s.Until, Period: s.Period, Max: s.Max}
		if s.Size != DefaultSize {
			mp.Size = s.Size
		}
		e.Data.Prices = append(e.Data.Prices, mp)
	}
	if err := o.Validate(); err != nil {
		return MCPError{}, Offer{}, err
	}
	return e, o, nil
}

// mcpPrice reads one entry of data.prices through the header's per-price rule: g and z are JSON strings, the
// numbers JSON number tokens taken as written; keyed, session and unknown keys are ignored.
func mcpPrice(raw json.RawMessage) (Price, Service, error) {
	var p Price
	s := Service{Size: DefaultSize}
	f, ok := jsonObject(raw)
	if !ok {
		return p, s, ErrMCPError
	}
	have := map[string]bool{}
	for _, k := range []string{"g", "z", "epoch", "until", "period", "max", "size"} {
		v, present := f[k]
		if !present {
			continue
		}
		val, isString := jsonString(v)
		if isString != (k == "g" || k == "z") {
			return p, s, ErrPriceField // g and z are strings, the rest numbers
		}
		if !isString {
			val = string(v) // the number token as written; a fraction, exponent or sign fails the header's rule
		}
		if _, err := setPriceField(&p, &s, k, val); err != nil {
			return p, s, err
		}
		have[k] = true
	}
	return p, s, requirePriceFields(have)
}

// jsonObject decodes raw when it is a JSON object, keys exact.
func jsonObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &m) != nil {
		return nil, false
	}
	return m, true
}

// jsonString decodes raw when it is a JSON string.
func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// Errors of ClientOrigin.
var (
	ErrNoOrigin       = errors.New("snp09: no configured backend origin: the client must not pay")
	ErrOriginMismatch = errors.New("snp09: the server reports another origin than the configured one: the client must not pay")
)

// ClientOrigin is the stdio MCP client's rule: it binds notes to the backend origin in its own configuration, never
// to one the server reports. Without a configured origin, or on a mismatch, it must not pay.
func ClientOrigin(configured, reported string) (string, error) {
	if configured == "" {
		return "", ErrNoOrigin
	}
	if reported != "" && reported != configured {
		return "", ErrOriginMismatch
	}
	return configured, nil
}
