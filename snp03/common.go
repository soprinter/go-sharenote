package snp03

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
	_ "github.com/soprinter/go-sharenote/v2/snp02" // registers the -aux ids in the SNP-01 registry
)

// The announcement kinds.
const (
	KindProvider = 31724
	KindNSP      = 31725
	KindPay      = 31726
)

// Lightning is the Pay announcement `d` value for destinations over Lightning, and the `lightning` pay method.
const Lightning = "lightning"

// OnChain is the `onchain` pay method.
const OnChain = "onchain"

// Error is an announcement that breaks a rule of SNP-03. Rule names the rule, Detail says what was found.
type Error struct {
	Rule   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "snp03: " + e.Rule
	}
	return "snp03: " + e.Rule + ": " + e.Detail
}

// Is matches an *Error by rule, so the sentinels below work with errors.Is.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Rule == e.Rule
}

// The rules, as sentinel errors.
var (
	ErrKind      = &Error{Rule: "kind"}
	ErrSignature = &Error{Rule: "signed by its author"}
	ErrD         = &Error{Rule: "exactly one d"}
	ErrURL       = &Error{Rule: "exactly one url, https with no trailing slash"}
	ErrG         = &Error{Rule: "g tags"}
	ErrMax       = &Error{Rule: "exactly one max"}
	ErrPrice     = &Error{Rule: "price tags"}
	ErrChain     = &Error{Rule: "c tags"}
	ErrFee       = &Error{Rule: "at most one fee"}
	ErrPayTag    = &Error{Rule: "pay tags"}
	ErrMin       = &Error{Rule: "at most one min"}
	ErrRelay     = &Error{Rule: "relay tags"}
)

// ErrContent is no longer returned: a Pay announcement's content may be a description (SNP-03).
//
// Deprecated: kept so code naming it still compiles; nothing returns it.
var ErrContent = &Error{Rule: "content"}

func fail(rule *Error, format string, a ...any) error {
	return &Error{Rule: rule.Rule, Detail: fmt.Sprintf(format, a...)}
}

// checkHead checks kind and signature and returns the single d value.
func checkHead(ev *nostr.Event, kind int) (string, error) {
	if ev.Kind != kind {
		return "", fail(ErrKind, "kind %d, want %d", ev.Kind, kind)
	}
	if err := evt.CheckSigned(ev); err != nil {
		return "", fail(ErrSignature, "%v", err)
	}
	return one(ev, "d", ErrD, func(s string) bool { return true })
}

// one returns the value of exactly one tag name, which must pass ok.
func one(ev *nostr.Event, name string, rule *Error, ok func(string) bool) (string, error) {
	tags := evt.All(ev, name)
	if len(tags) != 1 {
		return "", fail(rule, "%d %s tags", len(tags), name)
	}
	if len(tags[0]) < 2 || !ok(tags[0][1]) {
		return "", fail(rule, "%v", tags[0])
	}
	return tags[0][1], nil
}

// relays reads the optional relay tags, each a wss URL.
func relays(ev *nostr.Event) ([]string, error) {
	var out []string
	for _, t := range evt.All(ev, "relay") {
		if len(t) < 2 || !evt.IsWSS(t[1]) {
			return nil, fail(ErrRelay, "%v", t)
		}
		out = append(out, t[1])
	}
	return out, nil
}

// registered reports whether id is an algorithm of the SNP-01 registry (with the SNP-02 ids).
func registered(id string) bool { _, ok := snp01.Lookup(id); return ok }

// IsChainID reports whether s names a chain: its genesis block id in 64 lowercase hex.
func IsChainID(s string) bool { return evt.IsHex64(s) }

// Address is an announcement's address `<kind>:<pubkey>:<d>`.
type Address struct {
	Kind   int
	PubKey string
	D      string
}

// String formats the address.
func (a Address) String() string { return strconv.Itoa(a.Kind) + ":" + a.PubKey + ":" + a.D }

// ErrAddress is returned by ParseAddress.
var ErrAddress = errors.New("snp03: address is not <kind>:<64 hex pubkey>:<d>")

// ParseAddress parses `<kind>:<pubkey>:<d>`; d may itself contain colons.
func ParseAddress(s string) (Address, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || !evt.IsHex64(parts[1]) {
		return Address{}, ErrAddress
	}
	k, ok := evt.ParseDecimal(parts[0])
	if !ok || k > 65535 {
		return Address{}, ErrAddress
	}
	return Address{Kind: int(k), PubKey: parts[1], D: parts[2]}, nil
}

// AddressOf returns the address of an announcement event (its kind, author and first d value).
func AddressOf(ev *nostr.Event) Address {
	d, _ := evt.Value(ev, "d")
	return Address{Kind: ev.Kind, PubKey: ev.PubKey, D: d}
}

// sign signs ev with secretKey and runs parse over the result, so Build never returns an announcement that does not
// validate.
func sign[T any](ev nostr.Event, secretKey string, parse func(*nostr.Event) (T, error)) (nostr.Event, error) {
	if err := ev.Sign(secretKey); err != nil {
		return nostr.Event{}, err
	}
	if _, err := parse(&ev); err != nil {
		return nostr.Event{}, err
	}
	return ev, nil
}
