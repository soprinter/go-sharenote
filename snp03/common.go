package snp03

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"

	"github.com/soprinter/go-sharenote/v3/internal/bech32"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/hostrule"
	"github.com/soprinter/go-sharenote/v3/snp01"
	_ "github.com/soprinter/go-sharenote/v3/snp02" // registers the -aux ids in the SNP-01 registry
)

// The announcement kinds.
const (
	KindProvider = 31724
	KindNSP      = 31725
	KindPay      = 31726
)

// Lightning is the Pay announcement `d` value for destinations over Lightning, and the `lightning` pay method.
const Lightning = "lightning"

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
	ErrKind = &Error{Rule: "kind"}
	// ErrCreatedAt is an event whose created_at is above 2^53 − 1.
	ErrCreatedAt = &Error{Rule: evt.CreatedAtRange}
	ErrSignature = &Error{Rule: "signed by its author"}
	ErrD         = &Error{Rule: "exactly one d"}
	ErrURL       = &Error{Rule: "exactly one url, https with no trailing slash"}
	// ErrProviderURL is a provider announcement carrying a url: SNP-06 has no HTTP transport, a provider is reached
	// at its author's kind:10050 inbox relays.
	ErrProviderURL = &Error{Rule: "no url"}
	ErrG           = &Error{Rule: "g tags"}
	ErrMax         = &Error{Rule: "exactly one max"}
	ErrHorizon     = &Error{Rule: "at most one horizon"}
	ErrPrice       = &Error{Rule: "price tags"}
	ErrChain       = &Error{Rule: "c tags"}
	ErrFee         = &Error{Rule: "at most one fee"}
	ErrPayTag      = &Error{Rule: "pay tags"}
	ErrMin         = &Error{Rule: "at most one min"}
	ErrRelay       = &Error{Rule: "relay tags"}
	ErrExpiration  = &Error{Rule: "at most one expiration, a decimal of at most 2^53 - 1"}
)

// MaxExpiration is the largest expiration an announcement may carry: 2^53 − 1.
const MaxExpiration = 1<<53 - 1

// Expiration reads ev's optional NIP-40 expiration tag (SNP-03 §Common rules): ok is false when it has none, and
// the error is ErrExpiration when it has more than one, or one that is not a decimal without leading zeros of at
// most MaxExpiration. From that second on the announcement is expired.
func Expiration(ev *nip01.Event) (at uint64, ok bool, err error) {
	tags := evt.All(ev, "expiration")
	switch {
	case len(tags) == 0:
		return 0, false, nil
	case len(tags) > 1:
		return 0, false, fail(ErrExpiration, "%d expiration tags", len(tags))
	}
	var v uint64
	if len(tags[0]) >= 2 {
		v, ok = evt.ParseDecimal(tags[0][1])
	}
	if !ok || v > MaxExpiration {
		return 0, false, fail(ErrExpiration, "%v", tags[0])
	}
	return v, true, nil
}

// expired reports whether an announcement expiring at at (when has) is expired at now.
func expired(at uint64, has bool, now uint64) bool { return has && now >= at }

// expirationTag appends the expiration tag, when there is one.
func expirationTag(tags [][]string, at uint64, has bool) [][]string {
	if !has {
		return tags
	}
	return append(tags, []string{"expiration", strconv.FormatUint(at, 10)})
}

func fail(rule *Error, format string, a ...any) error {
	return &Error{Rule: rule.Rule, Detail: fmt.Sprintf(format, a...)}
}

// checkHead checks kind and signature and returns the single d value.
func checkHead(ev *nip01.Event, kind int) (string, error) {
	if ev.Kind != kind {
		return "", fail(ErrKind, "kind %d, want %d", ev.Kind, kind)
	}
	if evt.CheckCreatedAt(ev) != nil {
		return "", fail(ErrCreatedAt, "created_at %d", ev.CreatedAt)
	}
	if err := evt.CheckSigned(ev); err != nil {
		return "", fail(ErrSignature, "%v", err)
	}
	return one(ev, "d", ErrD, func(string) bool { return true })
}

// one returns the value of exactly one tag name, which must pass ok.
func one(ev *nip01.Event, name string, rule *Error, ok func(string) bool) (string, error) {
	tags := evt.All(ev, name)
	if len(tags) != 1 {
		return "", fail(rule, "%d %s tags", len(tags), name)
	}
	if len(tags[0]) < 2 || !ok(tags[0][1]) {
		return "", fail(rule, "%v", tags[0])
	}
	return tags[0][1], nil
}

// MaxRelays is the most relay tags a Pay announcement may carry; an SNP-04 offer and an SNP-06 order are bounded
// the same.
const MaxRelays = 8

// CheckRelays checks a relay list as the relay tags of a Pay announcement (and of an SNP-04 offer or an SNP-06
// order) are bounded: at most MaxRelays, each a wss:// URL. The error matches ErrRelay. An event whose list breaks
// it is not valid: refuse it, never truncate the list.
func CheckRelays(relays []string) error {
	if len(relays) > MaxRelays {
		return fail(ErrRelay, "%d relay tags, at most %d", len(relays), MaxRelays)
	}
	for _, r := range relays {
		if !evt.IsWSS(r) {
			return fail(ErrRelay, "relay %q is not a wss:// URL", r)
		}
	}
	return nil
}

// relays reads the optional relay tags (CheckRelays).
func relays(ev *nip01.Event) ([]string, error) {
	var out []string
	for _, t := range evt.All(ev, "relay") {
		if len(t) < 2 {
			return nil, fail(ErrRelay, "%v", t)
		}
		out = append(out, t[1])
	}
	if err := CheckRelays(out); err != nil {
		return nil, err
	}
	return out, nil
}

// registered reports whether id is an algorithm of the SNP-01 registry (with the SNP-02 ids).
func registered(id string) bool { _, ok := snp01.Lookup(id); return ok }

// IsGenesisID reports whether s names a chain as a Pay announcement does: its genesis block id in 64 lowercase hex.
// An NSP announcement names chains by registry ChainId instead (types.ChainID).
func IsGenesisID(s string) bool { return evt.IsHex64(s) }

// MaxLightningAddress is the longest Lightning address accepted, in bytes.
const MaxLightningAddress = 320

// IsLightningAddress reports whether s is a LUD-16 Lightning address `<name>@<domain>`: name 1 or more of
// a-z 0-9 - _ . +, domain a lowercase DNS name of dot-joined labels (letters, digits, inner hyphens, each 1 to 63
// bytes) with at least two labels, the whole at most MaxLightningAddress bytes.
func IsLightningAddress(s string) bool {
	if len(s) > MaxLightningAddress {
		return false
	}
	name, domain, ok := strings.Cut(s, "@")
	if !ok || name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' && c != '+' {
			return false
		}
	}
	return IsDomain(domain)
}

// MaxLNURL is the longest LNURL a Pay announcement's lightning destination may be, in characters.
const MaxLNURL = 2048

// DecodeLNURL reads a LUD-01 LNURL: bech32 (not mixed case, a valid bech32 checksum, at most MaxLNURL characters) with
// the human-readable part "lnurl", whose data is the URL's bytes, all ASCII (P3R6-PAR-04: a byte past 0x7F is no URL
// any reader takes alike). ok is false for anything else.
func DecodeLNURL(s string) (string, bool) {
	hrp, data, ok := bech32.Decode(s, MaxLNURL)
	if !ok || hrp != "lnurl" {
		return "", false
	}
	for _, c := range data {
		if c >= 0x80 {
			return "", false
		}
	}
	return string(data), true
}

// IsLightningDestination reports whether s is a Pay announcement's lightning destination (SNP-03 §Pay, P3F5-10,
// P3F6-2): a Lightning address (IsLightningAddress: its domain a DNS name, never an IP address), or an LNURL
// (DecodeLNURL) whose URL is "https://", a host under the same rule — a DNS name (IsDomain), never an IP literal or a
// single label such as localhost — with an optional port, then nothing, a path, or a path and a query: no user info,
// fragment, whitespace or non-ASCII character. So a payer's LNURL lookup never resolves a host another reader takes
// for another address, nor one written as an internal address; what a name resolves to is checked when dialling
// (PublicAddr).
func IsLightningDestination(s string) bool {
	if IsLightningAddress(s) {
		return true
	}
	u, ok := DecodeLNURL(s)
	return ok && hostrule.URL(u, "https", false, true) && IsDomain(lnurlHost(u)) && !isSecret(u)
}

// lnurlHost is the host of an https URL hostrule.URL accepted: the authority up to the path or query, its port cut.
func lnurlHost(u string) string {
	a := strings.TrimPrefix(u, "https://")
	if i := strings.IndexAny(a, "/?"); i >= 0 {
		a = a[:i]
	}
	if strings.HasPrefix(a, "[") {
		return a // an IPv6 literal: never a DNS name
	}
	h, _, _ := strings.Cut(a, ":")
	return h
}

// IsDomain reports whether s is a lowercase DNS name of at least two dot-joined labels, each 1 to 63 bytes of
// letters, digits and inner hyphens, the whole at most 253 bytes, whose last label is neither all digits nor 0x and
// hex digits (SNP-04 §Username, P3F4-6): a NIP-05 or Lightning-address domain is a name, never an IP address — not a
// dotted quad, and not one of the shorthand forms a WHATWG URL parser or inet_aton reads as one (0x7f.1, example.123),
// which other readers would dial as an internal address. Internationalized names are given in their A-label (xn--)
// form.
func IsDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || hostrule.EndsInNumber(s) {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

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
func AddressOf(ev *nip01.Event) Address {
	d, _ := evt.Value(ev, "d")
	return Address{Kind: ev.Kind, PubKey: ev.PubKey, D: d}
}

// sign signs ev with secretKey and runs parse over the result, so Build never returns an announcement that does not
// validate.
func sign[T any](ev nip01.Event, secretKey string, parse func(*nip01.Event) (T, error)) (nip01.Event, error) {
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, err
	}
	if _, err := parse(&ev); err != nil {
		return nip01.Event{}, err
	}
	return ev, nil
}
