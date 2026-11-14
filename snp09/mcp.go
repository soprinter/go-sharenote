package snp09

import (
	"encoding/json"
	"errors"

	"github.com/soprinter/go-sharenote/v2/snp01"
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

// ParseMCPError decodes the JSON-RPC error and returns it with its offer (keyed and session are HTTP-only, so
// false and 0). An error whose code is 503 gives ErrNoPrice: the service has no price, so the client does not pay.
func ParseMCPError(b []byte) (MCPError, Offer, error) {
	var head struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(b, &head) == nil && head.Code != nil && *head.Code == MCPNoPriceCode {
		return MCPError{}, Offer{}, ErrNoPrice
	}
	var e MCPError
	if err := json.Unmarshal(b, &e); err != nil || e.Code != MCPCode {
		return MCPError{}, Offer{}, ErrMCPError
	}
	var o Offer
	for i, mp := range e.Data.Prices {
		z, err := snp01.ParseZBit(mp.Z)
		if err != nil {
			return MCPError{}, Offer{}, ErrMCPError
		}
		s := Service{Epoch: mp.Epoch, Until: mp.Until, Period: mp.Period, Max: mp.Max, Size: mp.Size}
		if s.Size == 0 {
			s.Size = DefaultSize
		}
		if i == 0 {
			o.Service = s
		} else if s != o.Service {
			return MCPError{}, Offer{}, ErrPriceDisagree
		}
		o.Prices = append(o.Prices, Price{Algorithm: mp.G, ZBit: z})
	}
	if err := o.Validate(); err != nil {
		return MCPError{}, Offer{}, err
	}
	return e, o, nil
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
