package snp05

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp03"
)

// KindZapRequest is the NIP-57 zap request kind.
const KindZapRequest = nip57.KindZapRequest

// MaxPayerRelays is the most relays a payer adds after the ones the payee announced with its address.
const MaxPayerRelays = 8

// MaxZapRelays is the most values a zap request's relays tag carries: the payee's (at most 8) and the payer's.
const MaxZapRelays = snp03.MaxRelays + MaxPayerRelays

// ErrNoCanonical is a zap request holding a character below U+0020 other than the NIP-01 escapes (\n \r \t \b \f),
// or a string that is not valid UTF-8 (two readers would decode it differently): it has no canonical serialization
// and is never paid.
var ErrNoCanonical = errors.New("snp05: zap request has no canonical serialization (a control character without a NIP-01 escape)")

// CanonicalZapRequest is the one serialization of a zap request (SNP-05 §Zaps): one JSON object with its keys in
// the order id, pubkey, created_at, kind, tags, content, sig; no whitespace; created_at and kind in decimal; every
// string in double quotes with exactly NIP-01's escapes — \n \" \\ \r \t \b \f — and every other character as
// itself, in UTF-8. A zap request read back from any relay, whatever its key order or escaping there, serializes to
// the same bytes, so it hashes to the invoice's description hash.
func CanonicalZapRequest(ev *nip01.Event) ([]byte, error) {
	strs := []string{ev.ID, ev.PubKey, ev.Content, ev.Sig}
	for _, t := range ev.Tags {
		strs = append(strs, t...)
	}
	for _, s := range strs {
		if !utf8.ValidString(s) {
			return nil, ErrNoCanonical
		}
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\b' && c != '\f' {
				return nil, ErrNoCanonical
			}
		}
	}
	tags, err := utils.MarshalTags(ev.Tags)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, len(tags)+len(ev.Content)+256)
	q := func(s string) []byte { return append(append([]byte{'"'}, utils.EscapeJSONString(s)...), '"') }
	b = append(b, `{"id":`...)
	b = append(b, q(ev.ID)...)
	b = append(b, `,"pubkey":`...)
	b = append(b, q(ev.PubKey)...)
	b = append(b, `,"created_at":`...)
	b = strconv.AppendUint(b, ev.CreatedAt, 10)
	b = append(b, `,"kind":`...)
	b = strconv.AppendInt(b, int64(ev.Kind), 10)
	b = append(b, `,"tags":`...)
	b = append(b, tags...)
	b = append(b, `,"content":`...)
	b = append(b, q(ev.Content)...)
	b = append(b, `,"sig":`...)
	b = append(b, q(ev.Sig)...)
	return append(b, '}'), nil
}

// DescriptionHash is the SHA-256 of the zap request's canonical serialization: the description hash its invoice
// must carry.
func DescriptionHash(ev *nip01.Event) ([32]byte, error) {
	b, err := CanonicalZapRequest(ev)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ZapRequest is what a zap request carries for a Sharenote payment (SNP-05 §Zaps): Payee, its p — the recipient's
// key (NIP-57): a payout's payee identity, or for a bare Lightning address (an ln: guest) its LNURL-pay server's
// nostrPubkey (P3F10-4; a reader checks the receipt's signer against the server keys it learned, never against p) —,
// the amount in msat, the relays (the payee's announced ones, then at
// most 8 of the payer's), and the tags of what it pays for (settles, an order's e, access).
type ZapRequest struct {
	// Signer is the key that signed the zap request (set by ParseZapRequest; ignored by Event and Sign). Any key may
	// sign a zap request that pays an order or access; a payout's is the issuer's (SNP-05 §Settling).
	Signer string
	// ID is the zap request's event id (set by ParseZapRequest; ignored by Event and Sign). A payout's payments are
	// ordered by their zap receipts, never by the request (PaidBefore, P3F7-4).
	ID         string
	Payee      string
	AmountMsat *big.Int
	Relays     []string
	Tags       [][]string
	Content    string
	CreatedAt  uint64
}

// ErrZapRelays is a relay list breaking the bounds of a zap request.
var ErrZapRelays = errors.New("snp05: zap request relays: the payee's (at most 8) then at most 8 of the payer's, each wss://")

// ZapRelays returns the relays tag values of a zap request: the payee's announced relays (at most 8), then at most
// MaxPayerRelays of the payer's own not already listed.
func ZapRelays(payee, payer []string) ([]string, error) {
	if snp03.CheckRelays(payee) != nil {
		return nil, ErrZapRelays
	}
	out := append([]string{}, payee...)
	added := 0
	for _, r := range payer {
		if !evt.IsWSS(r) {
			return nil, ErrZapRelays
		}
		dup := false
		for _, x := range out {
			dup = dup || x == r
		}
		if dup {
			continue
		}
		if added == MaxPayerRelays {
			return nil, ErrZapRelays
		}
		out = append(out, r)
		added++
	}
	return out, nil
}

// Event returns the unsigned kind:9734: tags p, amount, relays, then z.Tags; content z.Content.
func (z *ZapRequest) Event() nip01.Event {
	tags := [][]string{{"p", z.Payee}, {"amount", z.AmountMsat.String()}, append([]string{"relays"}, z.Relays...)}
	tags = append(tags, z.Tags...)
	return nip01.Event{Kind: KindZapRequest, CreatedAt: z.CreatedAt, Tags: tags, Content: z.Content}
}

// Sign signs the zap request with any key and checks it reads back (ParseZapRequest).
func (z *ZapRequest) Sign(secretKey string) (nip01.Event, error) {
	ev := z.Event()
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, err
	}
	if _, err := ParseZapRequest(&ev); err != nil {
		return nip01.Event{}, err
	}
	return ev, nil
}

// ZapError is a zap request a Sharenote payee does not count, or a payer does not pay.
type ZapError struct{ Reason string }

func (e *ZapError) Error() string { return "snp05: zap: " + e.Reason }

// Is matches by reason.
func (e *ZapError) Is(target error) bool {
	t, ok := target.(*ZapError)
	return ok && t.Reason == e.Reason
}

// The zap refusals.
var (
	ErrZapRequest     = &ZapError{Reason: "not a validly signed kind:9734"}
	ErrZapCreatedAt   = &ZapError{Reason: evt.CreatedAtRange}
	ErrZapPayee       = &ZapError{Reason: "not exactly one p, a 64 lowercase hex key"}
	ErrZapAmount      = &ZapError{Reason: "not exactly one amount, a positive number of msat at most 922337203685477580"}
	ErrZapRelaysTag   = &ZapError{Reason: "relays tag missing or out of bounds"}
	ErrZapCanonical   = &ZapError{Reason: "no canonical serialization"}
	ErrInvoiceAmount  = &ZapError{Reason: "invoice amount is not the zap request's amount"}
	ErrInvoiceRange   = &ZapError{Reason: "amount outside the server's minSendable and maxSendable"}
	ErrInvoiceHash    = &ZapError{Reason: "invoice description hash is not the SHA-256 of the canonical serialization"}
	ErrInvoiceNetwork = &ZapError{Reason: "invoice on another network"}
	ErrServerNostr    = &ZapError{Reason: "the LNURL-pay server does not answer allowsNostr with a nostrPubkey"}
	// ErrInvoicePaymentHash is an invoice without a payment hash (64 lowercase hex), or whose payment hash the payer
	// already paid or tried for any zap request, whatever the outcome (P3F9-2): one hash is one payment, so the payout
	// is held and retried with a fresh invoice.
	ErrInvoicePaymentHash = &ZapError{Reason: "invoice payment hash missing, or already paid or tried"}
)

// ParseZapRequest reads a zap request as a Sharenote payee counts it: a kind:9734 with a valid id and signature (any
// key may sign), exactly one p (64 lowercase hex), exactly one amount (a positive decimal without leading zeros, at
// most MaxZapMsat, the most a bolt11 a reader reads carries, P3F13-1: a request past it is one whose receipt no
// reader reads, so it is never paid nor counted), one relays tag of 1 to MaxZapRelays wss:// values, and a canonical serialization.
func ParseZapRequest(ev *nip01.Event) (*ZapRequest, error) {
	if ev.Kind == KindZapRequest && evt.CheckCreatedAt(ev) != nil {
		return nil, ErrZapCreatedAt
	}
	if ev.Kind != KindZapRequest || evt.CheckSigned(ev) != nil {
		return nil, ErrZapRequest
	}
	ps := evt.All(ev, "p")
	if len(ps) != 1 || len(ps[0]) < 2 || !evt.IsHex64(ps[0][1]) {
		return nil, ErrZapPayee
	}
	as := evt.All(ev, "amount")
	if len(as) != 1 || len(as[0]) < 2 || !evt.IsPositiveDecimal(as[0][1]) {
		return nil, ErrZapAmount
	}
	amount, _ := evt.ParseBig(as[0][1], evt.MaxDigits) // IsPositiveDecimal above: at most 20 digits
	if amount.Cmp(maxZapMsat) > 0 {
		return nil, ErrZapAmount
	}
	rs := evt.All(ev, "relays")
	if len(rs) != 1 || len(rs[0]) < 2 || len(rs[0])-1 > MaxZapRelays {
		return nil, ErrZapRelaysTag
	}
	for _, r := range rs[0][1:] {
		if !evt.IsWSS(r) {
			return nil, ErrZapRelaysTag
		}
	}
	if _, err := CanonicalZapRequest(ev); err != nil {
		return nil, ErrZapCanonical
	}
	z := &ZapRequest{Signer: ev.PubKey, ID: ev.ID, Payee: ps[0][1], AmountMsat: amount, Relays: append([]string{}, rs[0][1:]...), Content: ev.Content, CreatedAt: ev.CreatedAt}
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] != "p" && t[0] != "amount" && t[0] != "relays" {
			z.Tags = append(z.Tags, append([]string{}, t...))
		}
	}
	return z, nil
}

// LNURLPay is what a payee's LNURL-pay server answered (LUD-06, NIP-57): its bounds in msat and its Nostr support.
type LNURLPay struct {
	MinSendable, MaxSendable *big.Int
	AllowsNostr              bool
	NostrPubkey              string
}

// Zappable reports whether a server may be paid by zap: it answers allowsNostr true and a nostrPubkey (64 lowercase
// hex). A server that does not is never paid; neither is one whose callback fails CheckCallback.
func (s *LNURLPay) Zappable() bool { return s.AllowsNostr && evt.IsHex64(s.NostrPubkey) }

// ErrCallback is an LNURL-pay callback a payer never calls (SNP-05 §Zaps, Paying, P3F7-2): the destination is unusable
// and the payout held.
var ErrCallback = &ZapError{Reason: "the LNURL-pay callback is not an https URL"}

// CheckCallback is the payer's check of the callback an LNURL-pay server answered (LUD-06) before calling it (SNP-05
// §Zaps, Paying, P3F7-2): "https://" in lower case, then an authority — a host of letters, digits, '.' and '-', or a
// bracketed IPv6 address of hex digits, ':' and '.', and an optional ':' with 1 to 5 digits —, then nothing or a '/'
// or '?' and the rest; every character visible ASCII, no backslash, no '#'. Every connection to it, and every redirect,
// goes through the dial guard (snp03.PayerClient), which reaches only public addresses and follows a redirect only to
// https; a callback that fails either is never called, and the payout is held.
func CheckCallback(callback string) error {
	rest, ok := strings.CutPrefix(callback, "https://")
	if !ok {
		return ErrCallback
	}
	for i := 0; i < len(callback); i++ {
		if c := callback[i]; c <= 0x20 || c >= 0x7f || c == '\\' || c == '#' {
			return ErrCallback
		}
	}
	auth := rest
	if k := strings.IndexAny(rest, "/?"); k >= 0 {
		auth = rest[:k]
	}
	host, port, hasPort := auth, "", false
	if strings.HasPrefix(auth, "[") {
		k := strings.IndexByte(auth, ']')
		if k < 0 {
			return ErrCallback
		}
		host, port = auth[:k+1], auth[k+1:]
		if port != "" {
			if port[0] != ':' {
				return ErrCallback
			}
			port, hasPort = port[1:], true
		}
		if !callbackChars(host[1:k], "0123456789abcdefABCDEF:.") || k == 1 {
			return ErrCallback
		}
	} else {
		if k := strings.LastIndexByte(auth, ':'); k >= 0 {
			host, port, hasPort = auth[:k], auth[k+1:], true
		}
		if host == "" || !callbackChars(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") {
			return ErrCallback
		}
	}
	if hasPort && (port == "" || len(port) > 5 || !callbackChars(port, "0123456789")) {
		return ErrCallback
	}
	return nil
}

func callbackChars(s, allowed string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(allowed, s[i]) < 0 {
			return false
		}
	}
	return true
}

// Invoice is what a payer reads from the invoice the server returned: its amount in msat (nil without one), its
// description hash, its network (the BOLT11 prefix: lnbc, lntb, lnbcrt, …) and its payment hash (64 lowercase hex).
type Invoice struct {
	AmountMsat      *big.Int
	DescriptionHash [32]byte
	Network         string
	PaymentHash     string
}

// CheckInvoice is the payer's check before paying the invoice returned for zap request zr (SNP-05 §Zaps, Paying):
// the server zappable, the invoice's amount exactly the request's
// amount and within minSendable and maxSendable, its description hash the SHA-256 of the request's canonical
// serialization, its network the one the payer pays on, and its payment hash one the payer never paid nor tried —
// tried reports whether the payer's books hold a hash, for any zap request and any outcome (nil: none). Any failure:
// the payer MUST NOT pay. A payout is checked with CheckPayoutInvoice.
func CheckInvoice(zr *nip01.Event, server *LNURLPay, inv *Invoice, network string, tried func(paymentHash string) bool) error {
	z, err := ParseZapRequest(zr)
	if err != nil {
		return err
	}
	return checkInvoice(zr, z, server, inv, network, tried)
}

// ErrPayoutUnreadable is a payout zap request no reader would read the receipt of (SNP-05 §Settling, P3F11-4): the
// payer MUST NOT pay it, and the payout is held — still owed, paid by a request that reads.
var ErrPayoutUnreadable = &ZapError{Reason: "payout-unreadable"}

// CheckPayoutRequest reports whether every reader would count payout zap request zr (SNP-05 §Settling, P3F11-4,
// P3F12-3): zr read as a payee counts it (ParseZapRequest, whose error it returns as is), then read as a reader reads
// it, ErrPayoutUnreadable on any failure — its receipt one a reader reads (no lnurl and no nonce tag, at most one P tag
// of 2 or more elements, 64 hex) and the zap level of JudgePayouts / JudgeLnPayouts as far as it needs no ledger
// (PayoutRead). It is the payout's rule only: ParseZapRequest, which order and access payments share (SNP-06/07, whose
// payers may be generic NIP-57 wallets writing lnurl), never applies it. PayoutZap and LnGuestZap always build a
// request that passes.
func CheckPayoutRequest(zr *nip01.Event) error {
	_, err := payoutRequest(zr)
	return err
}

// PayoutRead is the zap level of a payout judgement that needs no ledger (SNP-05 §Settling, P3F12-3), the same
// functions JudgePayouts and JudgeLnPayouts run: exactly one payee tag (ParsePayee), 64 lowercase hex (ErrPayee) or an
// ln: guest's ln:<address>; for a key payee its settles tags (ParseSettles), each single tag of a positive msat, and
// exactly one e tag (ErrPayoutOffer); for an ln: guest its period tags and their one e (ParseLnPeriods). A zap that
// fails it settles nothing for any reader.
func PayoutRead(z *ZapRequest) error {
	p, err := ParsePayee(z.Tags)
	if err != nil {
		return err
	}
	if strings.HasPrefix(p, "ln:") {
		if p == "ln:" {
			return ErrPayee
		}
		_, err := ParseLnPeriods(z.Tags, z.AmountMsat)
		return err
	}
	if !evt.IsHex64(p) {
		return ErrPayee
	}
	ss, err := ParseSettles(z.Tags, z.AmountMsat)
	if err != nil {
		return err
	}
	for _, s := range ss {
		if !s.IsRange() && s.Msat.Sign() == 0 {
			return errZeroSingle
		}
	}
	_, err = payoutOffer(z.Tags)
	return err
}

func payoutRequest(zr *nip01.Event) (*ZapRequest, error) {
	z, err := ParseZapRequest(zr)
	if err != nil {
		return nil, err
	}
	if len(evt.All(zr, "lnurl")) != 0 || len(evt.All(zr, "nonce")) != 0 || PayoutRead(z) != nil {
		return nil, ErrPayoutUnreadable
	}
	ps := 0
	for _, t := range zr.Tags {
		if len(t) >= 2 && t[0] == "P" {
			if ps++; ps > 1 || len(t[1]) != 64 || !evt.IsLowerHex(strings.ToLower(t[1])) {
				return nil, ErrPayoutUnreadable
			}
		}
	}
	return z, nil
}

// CheckPayoutInvoice is CheckInvoice for a payout (SNP-05 §Zaps, Paying, and §Settling): a request every reader
// counts (CheckPayoutRequest: ParseZapRequest's error, then payout-unreadable), then every check of CheckInvoice. Any
// failure: the payer MUST NOT pay, and the payout is held. A failure of CheckInvoice's checks is a hold at the payee's
// destination, shown as SNP-08 no-pay-address; only a request the payer itself refuses — not valid by SNP-05 §Zaps
// (ParseZapRequest's errors) or payout-unreadable — carries no flag (P3F13-2, P3R14-COR-03).
func CheckPayoutInvoice(zr *nip01.Event, server *LNURLPay, inv *Invoice, network string, tried func(paymentHash string) bool) error {
	z, err := payoutRequest(zr)
	if err != nil {
		return err
	}
	return checkInvoice(zr, z, server, inv, network, tried)
}

func checkInvoice(zr *nip01.Event, z *ZapRequest, server *LNURLPay, inv *Invoice, network string, tried func(paymentHash string) bool) error {
	if !server.Zappable() {
		return ErrServerNostr
	}
	if inv.AmountMsat == nil || inv.AmountMsat.Cmp(z.AmountMsat) != 0 {
		return ErrInvoiceAmount
	}
	if server.MinSendable == nil || server.MaxSendable == nil || z.AmountMsat.Cmp(server.MinSendable) < 0 ||
		z.AmountMsat.Cmp(server.MaxSendable) > 0 {
		return ErrInvoiceRange
	}
	h, err := DescriptionHash(zr)
	if err != nil || h != inv.DescriptionHash {
		return ErrInvoiceHash
	}
	if inv.Network == "" || inv.Network != network {
		return ErrInvoiceNetwork
	}
	if !evt.IsHex64(inv.PaymentHash) || tried != nil && tried(inv.PaymentHash) {
		return ErrInvoicePaymentHash
	}
	return nil
}

// Settled is what the payee's own wallet confirms of an incoming payment: PaymentHash settled, for an invoice of
// AmountMsat with DescriptionHash, ReceivedMsat received for it (at least AmountMsat: a payer may overpay an
// invoice), at SettledAt (Unix seconds). The payment hash is the payment's identity everywhere (P3F-4): the same hash
// seen again — a re-delivered notification, a lookup after a restart — is the same payment and changes nothing; a
// second payment is one with another hash, even for the same zap request.
type Settled struct {
	PaymentHash     [32]byte
	AmountMsat      *big.Int
	ReceivedMsat    *big.Int
	DescriptionHash [32]byte
	SettledAt       uint64
}

// ErrPaymentHash is a settled payment the wallet reported without a payment hash: it cannot be told apart from
// another, so it never counts.
var ErrPaymentHash = errors.New("snp05: a settled payment without its payment hash")

// ErrReceivedAmount is a settled payment the wallet reports with no received amount, or less received than its
// invoice's amount: it never counts.
var ErrReceivedAmount = &ZapError{Reason: "received amount missing or below the invoice amount"}

// Received checks that a settled payment counts as received for zap request zr (SNP-05 §Zaps, Received): a payment
// hash, the request validly signed with exactly one amount equal to the invoice's, at least that much received, and
// the invoice's description hash the SHA-256 of the request's canonical serialization. A zap receipt (kind:9735) is
// never proof; only the payee's wallet confirms a payment. It returns the parsed request and the excess — what the
// payer sent above the request's amount (P3F2-5, P3R2-MON-05): the payment counts at the amount, and the payee holds
// the excess for refund under the same payment hash.
func Received(zr *nip01.Event, s *Settled) (*ZapRequest, *big.Int, error) {
	if s.PaymentHash == ([32]byte{}) {
		return nil, nil, ErrPaymentHash
	}
	z, err := ParseZapRequest(zr)
	if err != nil {
		return nil, nil, err
	}
	if s.AmountMsat == nil || s.AmountMsat.Cmp(z.AmountMsat) != 0 {
		return nil, nil, ErrInvoiceAmount
	}
	if s.ReceivedMsat == nil || s.ReceivedMsat.Cmp(s.AmountMsat) < 0 {
		return nil, nil, ErrReceivedAmount
	}
	h, err := DescriptionHash(zr)
	if err != nil || h != s.DescriptionHash {
		return nil, nil, ErrInvoiceHash
	}
	return z, new(big.Int).Sub(s.ReceivedMsat, s.AmountMsat), nil
}

// PayoutDestination returns where a payout to a payee is paid (SNP-05 §Zaps, Paying, P3F11-5): the first pay
// destination of method lightning of its Pay announcement version (signed by the payee's key; its d is lightning,
// the only one ParsePay reads, P3F13-3), and only that one — never a later one when it does not answer, so a reader
// learns the one server key of each version it holds, the one the payer used; a reader that never saw a version never
// learns its key, and counts no payout paid by it (P3R13-MON-03). ok is false when the payee has no such announcement
// or it has no lightning destination. When that destination's server is not zappable, or its callback or the invoice
// it answers fails any other check of Paying, the payout is held as well (SNP-08 no-pay-address, P3F13-2): still
// owed, paid once its destination answers a usable invoice — its announcement, its address or its server fixed
// (P3R14-UX-L03). pay is the payee's current valid version, parsed by
// snp03.ParsePay (SNP-03: the newest version at the address, not expired, not withdrawn — snp03 resolves it), which
// this function does not check (P3R12-COR-03); an older, expired or withdrawn one is never paid by, so pass nil and
// the payout is held.
func PayoutDestination(payee string, pay *snp03.Pay) (string, bool) {
	if pay == nil || pay.PubKey != payee {
		return "", false
	}
	for _, d := range pay.Destinations {
		if d.Method == snp03.Lightning {
			return d.Destination, true
		}
	}
	return "", false
}
