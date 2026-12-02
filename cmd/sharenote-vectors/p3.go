package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"sort"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp04"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp06"
)

// The P3 vector files (snp03-nsp, snp04-pricing, snp05-zaps, snp06-zap) are {"snp", "about", "cases": [...]}, each
// case {"case", "kind", …inputs, "expect": {…}}. The outcome is {"cases": [{"case", "kind", …outcome}]} in input
// order, each outcome holding exactly the keys of its expect.

type p3Case struct {
	Case string `json:"case"`
	Kind string `json:"kind"`

	EventJSON  string          `json:"event_json"`
	EventHex   string          `json:"event_hex"`
	EventObj   json.RawMessage `json:"event_object"`
	Event      *nip01.Event    `json:"event"`
	Old        *nip01.Event    `json:"old"`
	New        *nip01.Event    `json:"new"`
	Group      string          `json:"group"`
	Versions   []nip01.Event   `json:"versions"`
	Index      int             `json:"index"`
	Offer      *nip01.Event    `json:"offer"`
	At         uint64          `json:"at"`
	Rate       string          `json:"rate"`
	Cap        string          `json:"cap"`
	Z          string          `json:"z"`
	CapApplied string          `json:"cap_applied"`
	Carry      string          `json:"carry"`
	Notes      []struct {
		Identity string `json:"identity"`
		ZBit     string `json:"zbit"`
	} `json:"notes"`
	Shares    []string `json:"shares"`
	Input     *string  `json:"input"`
	Password  string   `json:"password"`
	Known     []string `json:"known"`
	RigSecret string   `json:"rig_secret"`

	ZapRequest *nip01.Event `json:"zap_request"`
	Server     *struct {
		MinSendable string `json:"min_sendable"`
		MaxSendable string `json:"max_sendable"`
		AllowsNostr bool   `json:"allows_nostr"`
		NostrPubkey string `json:"nostr_pubkey"`
	} `json:"server"`
	Invoice *struct {
		Amount          *string `json:"amount"`
		DescriptionHash string  `json:"description_hash"`
		Network         string  `json:"network"`
		PaymentHash     string  `json:"payment_hash"`
	} `json:"invoice"`
	Network string  `json:"network"`
	Payout  bool    `json:"payout"` // P3F11-4: check_invoice for a payout (CheckPayoutInvoice)
	Bolt11  *string `json:"bolt11"` // P3F10-2: a bolt11 read alone by SNP-05's grammar
	// Receipt is kept as its text (P3R13-ATT-01, PAR-L01): a zap_receipt case reads it with the strict SNP-01 reader,
	// so a created_at no uint64 holds (2^64, -1, 1e3, 1.0) is that case's receipt-invalid, never a whole-file abort.
	Receipt json.RawMessage `json:"receipt"`
	Parts   []nip01.Event   `json:"parts"`
	Found   []struct {
		Record    string  `json:"record"`
		CreatedAt *uint64 `json:"created_at"`
		Minted    bool    `json:"minted"`
		Shown     *uint64 `json:"shown"`
	} `json:"found"`
	Pair []nip01.Event `json:"pair"`
	// P3F9-4: a due period is its receipt and index; what it pays is the ledger's (period_owed, pot_owed).
	Owed []struct {
		Receipt string `json:"receipt"`
		Period  uint64 `json:"period"`
	} `json:"owed"`
	// P3F9-1: the nostrPubkeys of the LNURL-pay servers the payee's (or the ln: guest's) payouts are paid at.
	ServerKeys []string `json:"server_keys"`
	// P3F9-2: the payment hashes the payer already paid or tried (check_invoice).
	Tried []string `json:"tried"`
	Zaps  []struct {
		ID        string     `json:"id"`
		CreatedAt uint64     `json:"created_at"`
		Signer    string     `json:"signer"`
		Amount    string     `json:"amount"`
		Tags      [][]string `json:"tags"`
		P         string     `json:"p"`
		// P3F7-4, P3F8-2: the zap receipt of this payment, which places it in the judging order: its id, signer,
		// created_at and the payment hash of its bolt11.
		PaymentHash      string `json:"payment_hash"`
		ReceiptID        string `json:"receipt_id"`
		ReceiptPubkey    string `json:"receipt_pubkey"`
		ReceiptCreatedAt uint64 `json:"receipt_created_at"`
	} `json:"zaps"`
	// P3F8-1: the issuer's own wallet payments (plan_settles, plan_ln_periods).
	Sent []struct {
		ID          string     `json:"id"`
		CreatedAt   uint64     `json:"created_at"`
		Signer      string     `json:"signer"`
		P           string     `json:"p"`
		Amount      string     `json:"amount"`
		Tags        [][]string `json:"tags"`
		PaymentHash string     `json:"payment_hash"`
		State       string     `json:"state"`
	} `json:"sent"`
	LnDue [][]any `json:"ln_due"`
	// P3R14-MON-01, N2SF-1/4: the payee's LNURL-pay server's minSendable and maxSendable (plan_settles,
	// plan_ln_periods); either one absent is none (minSendable none: 1 msat; maxSendable none: everything held).
	MinSendable string `json:"min_sendable"`
	MaxSendable string `json:"max_sendable"`
	Receipts    map[string]struct {
		Offer  string `json:"offer"`
		Pot    bool   `json:"pot"`
		Period uint64 `json:"period"`
		Final  bool   `json:"final"`
	} `json:"receipts"`
	PeriodOwed map[string]string `json:"period_owed"`
	PotOwed    string            `json:"pot_owed"`

	Order        *nip01.Event    `json:"order"`
	Quote        *nip01.Event    `json:"quote"`
	Announcement *nip01.Event    `json:"announcement"`
	Pay          *nip01.Event    `json:"pay"`
	Now          int64           `json:"now"`
	Margin       int64           `json:"margin"`
	PaidBefore   bool            `json:"paid_before"`
	MaxMsat      string          `json:"max_msat"`
	Payee        string          `json:"payee"`
	NotFinal     []uint64        `json:"not_final"`
	Guest        string          `json:"guest"`
	IP           string          `json:"ip"`
	Callback     string          `json:"callback"`
	LnOwed       [][]any         `json:"ln_owed"`
	Issuer       string          `json:"issuer"`
	Price        string          `json:"price"`
	Steps        json.RawMessage `json:"steps"`

	Record        string          `json:"record"`
	Records       []string        `json:"records"`
	ViaEvent      *nip01.Event    `json:"via_event"`
	Rumor         *nip01.Event    `json:"rumor"`
	Announcements []nip01.Event   `json:"announcements"`
	Earlier       *nip01.Event    `json:"earlier"`
	Later         *nip01.Event    `json:"later"`
	MaxBytes      *int            `json:"max_bytes"`
	MaxOpen       int             `json:"max_open"`
	QuoteTTL      int64           `json:"quote_ttl"`
	Orders        json.RawMessage `json:"orders"`
	Count         []*uint64       `json:"count"`
	Deliveries    []struct {
		Order  int    `json:"order"`
		Record string `json:"record"`
	} `json:"deliveries"`

	Scope      string          `json:"scope"`
	Owners     []string        `json:"owners"`
	Guests     []string        `json:"guests"`
	Rig        json.RawMessage `json:"rig"`
	Requester  string          `json:"requester"`
	E          string          `json:"e"`
	Every      int64           `json:"every"`
	Own        int64           `json:"own"`
	GuestEvery int64           `json:"guest_every"`
}

// paymentStep is one step of a payment_script: op "" (absent) a payment the wallet confirms — amount the invoice's,
// received what the wallet received (absent: the amount) —; "refund" the operator refunding payment_hash; "forget"
// the provider forgetting what it may at now (outcome ["forget", whether the order is still held]); "unpaid" the
// order's lookup finding no payment at now (outcome ["unpaid", the state sent or null]).
type paymentStep struct {
	Op         string      `json:"op"`
	ZapRequest nip01.Event `json:"zap_request"`
	Amount     string      `json:"amount"`
	Received   string      `json:"received"`
	Hash       *string     `json:"description_hash"`
	PayHash    string      `json:"payment_hash"`
	SettledAt  uint64      `json:"settled_at"`
	Now        int64       `json:"now"`
}

// receiptEvent decodes a receipt or part case's receipt, a test input in the harness's own form.
func (c *p3Case) receiptEvent() (*nip01.Event, error) {
	var ev nip01.Event
	if err := json.Unmarshal(c.Receipt, &ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

func p3File(b []byte) (obj, error) {
	var v struct {
		Cases []json.RawMessage `json:"cases"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := []any{}
	for _, raw := range v.Cases {
		var c p3Case
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		o, err := p3Outcome(&c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		o["case"], o["kind"] = c.Case, c.Kind
		out = append(out, o)
	}
	return obj{"cases": out}, nil
}

// harnessDecimal reads a harness input number: a canonical decimal (digits, no sign, no leading zero) of any length, as
// the JS and Python CLIs read it (an LNURL server's bound is no SNP field: SNP-01's 20 digits do not apply to it).
// sendable reads the server bounds of a plan: each a canonical decimal of any length, or absent (nil).
func sendable(c *p3Case) (lo, hi *big.Int, err error) {
	if c.MinSendable != "" {
		if lo, err = harnessDecimal("min_sendable", c.MinSendable); err != nil {
			return nil, nil, err
		}
	}
	if c.MaxSendable != "" {
		if hi, err = harnessDecimal("max_sendable", c.MaxSendable); err != nil {
			return nil, nil, err
		}
	}
	return lo, hi, nil
}

func harnessDecimal(name, s string) (*big.Int, error) {
	if !evt.IsDecimalN(s, len(s)) {
		return nil, fmt.Errorf("%s: not a canonical decimal: %q", name, s)
	}
	v, _ := new(big.Int).SetString(s, 10)
	return v, nil
}

func bigOf(s string) (*big.Int, error) {
	if s == "" {
		return new(big.Int), nil
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("not a decimal: %q", s)
	}
	return v, nil
}

func idOf(s string) ([32]byte, error) {
	var k [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("identity %q", s)
	}
	copy(k[:], b)
	return k, nil
}

func strs(s []string) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func p3Outcome(c *p3Case) (obj, error) {
	reader := snp03.DefaultReader()
	switch c.Kind {
	// ---------------------------------------------------------------- SNP-01
	case "event_id":
		// The event as the SDK reads JSON text (an unpaired surrogate escape becomes U+FFFD), its NIP-01
		// serialization and id, and whether it verifies (evt.CheckSigned).
		ev, err := snp01.ReadEvent([]byte(c.EventJSON))
		if err != nil {
			return nil, err
		}
		ser, err := ev.Serialize()
		if err != nil {
			return nil, err
		}
		return obj{"id": evt.ID(&ev), "serialized": string(ser), "valid": evt.CheckSigned(&ev) == nil}, nil
	case "event_read":
		// SNP-01 §Reading an event: malformed, created-at-range (no id computed), or the event read: its id, its
		// content and whether it verifies.
		// The text is event_json, or the bytes of event_hex (a text that may not be UTF-8, P3R3-PAR-01).
		text := []byte(c.EventJSON)
		if c.EventHex != "" {
			var err error
			if text, err = hex.DecodeString(c.EventHex); err != nil {
				return nil, err
			}
		}
		ev, err := snp01.ReadEvent(text)
		if code := evt.ReadCode(err); code != "" {
			return obj{"read": code}, nil
		}
		return obj{"read": "ok", "id": evt.ID(&ev), "content": ev.Content, "valid": evt.CheckSigned(&ev) == nil}, nil
	case "plaintext_read":
		// A seal or rumor plaintext as its bytes (P3F4-10): event_read's outcome, U+FFFD in any string malformed.
		text, err := hex.DecodeString(c.EventHex)
		if err != nil {
			return nil, err
		}
		ev, err := snp01.ReadPlaintext(text)
		if code := evt.ReadCode(err); code != "" {
			return obj{"read": code}, nil
		}
		return obj{"read": "ok", "id": evt.ID(&ev), "content": ev.Content, "valid": evt.CheckSigned(&ev) == nil}, nil
	case "event_verify":
		// An event given as an object (P3R3-ATT-03, PAR-05): Go holds no object with other keys, so it reads the
		// object's JSON text strictly, then verifies it.
		ev, err := snp01.ReadEvent(c.EventObj)
		return obj{"valid": err == nil && evt.CheckSigned(&ev) == nil}, nil
	// ---------------------------------------------------------------- SNP-03
	case "nsp":
		n, err := snp03.ParseNSP(c.Event)
		if err != nil {
			return obj{"valid": false, "usable": nil, "unknowns": nil}, nil
		}
		unk := []any{}
		for _, u := range n.Unknowns {
			unk = append(unk, u.Path)
		}
		return obj{"valid": true, "usable": strs(n.UsableGroups(reader)), "unknowns": unk}, nil
	case "nsp_group":
		n, err := snp03.ParseNSP(c.Event)
		if err != nil {
			return nil, err
		}
		u, err := n.Usable(c.Group, reader)
		if err != nil {
			var ue *snp03.UnusableError
			if !errors.As(err, &ue) {
				return nil, err
			}
			return obj{"usable": false, "reason": ue.Code, "aux": nil, "endpoints": nil}, nil
		}
		aux, eps := []any{}, []any{}
		for _, a := range u.Aux {
			aux = append(aux, string(a.ID))
		}
		for _, e := range u.Endpoints {
			eps = append(eps, e.Url)
		}
		return obj{"usable": true, "reason": nil, "aux": aux, "endpoints": eps}, nil
	case "auto_accept":
		o, err1 := snp03.ParseNSP(c.Old)
		n, err2 := snp03.ParseNSP(c.New)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("versions: %v %v", err1, err2)
		}
		var ae *snp03.AskError
		if err := snp03.AutoAccept(&o, &n, c.Group, reader); errors.As(err, &ae) {
			return obj{"auto_acceptable": false, "reason": ae.Code}, nil
		} else if err != nil {
			return nil, err
		}
		return obj{"auto_acceptable": true, "reason": nil}, nil
	case "group_id":
		var vs []snp03.NSP
		for i := range c.Versions {
			v, err := snp03.ParseNSP(&c.Versions[i])
			if err != nil {
				return nil, err
			}
			vs = append(vs, v)
		}
		return obj{"taken": snp03.CheckGroupID(&vs[c.Index], vs, c.Group) != nil}, nil
	case "group_newest":
		var vs []snp03.NSP
		for i := range c.Versions {
			v, err := snp03.ParseNSP(&c.Versions[i])
			if err != nil {
				return nil, err
			}
			vs = append(vs, v)
		}
		if v, ok := snp03.GroupNewest(vs, c.Group); ok {
			return obj{"newest": v.ID}, nil
		}
		return obj{"newest": nil}, nil
	case "provider_payment":
		p, err := snp03.ParseProvider(c.Event)
		if err != nil {
			return obj{"valid": false, "zap": nil}, nil
		}
		if z, ok := p.Zap(); ok {
			return obj{"valid": true, "zap": z.Address}, nil
		}
		return obj{"valid": true, "zap": nil}, nil
	case "public_addr":
		ip, err := netip.ParseAddr(c.IP)
		if err != nil {
			return nil, err
		}
		return obj{"public": snp03.PublicAddr(ip)}, nil
	case "pay":
		p, err := snp03.ParsePay(c.Event)
		if err != nil {
			return obj{"valid": false, "lightning": nil}, nil
		}
		if d, ok := p.Lightning(); ok {
			return obj{"valid": true, "lightning": d.Destination}, nil
		}
		return obj{"valid": true, "lightning": nil}, nil

	// ---------------------------------------------------------------- SNP-04
	case "offer":
		o, err := snp04.ParseOffer(c.Event)
		if err != nil {
			return obj{"valid": false, "rule": string(snp04.RuleOf(err)), "pays": false, "per_note": false}, nil
		}
		return obj{"valid": true, "rule": nil, "pays": o.Pays(), "per_note": o.PerNote()}, nil
	case "period_of":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		k, ok := o.PeriodOf(c.At)
		if !ok {
			return obj{"period": nil, "start": nil, "end": nil}, nil
		}
		s, e, _ := o.Period(k)
		return obj{"period": k, "start": s, "end": e}, nil
	case "part_amounts":
		rate, err := bigOf(c.Rate)
		if err != nil {
			return nil, err
		}
		cp, err := bigOf(c.Cap)
		if err != nil {
			return nil, err
		}
		applied, err := bigOf(c.CapApplied)
		if err != nil {
			return nil, err
		}
		z, err := snp01.ParseZBit(c.Z)
		if err != nil {
			return nil, err
		}
		var dues []snp04.Due
		for _, n := range c.Notes {
			id, err := idOf(n.Identity)
			if err != nil {
				return nil, err
			}
			nz, err := snp01.ParseZBit(n.ZBit)
			if err != nil {
				return nil, err
			}
			dues = append(dues, snp04.Due{Identity: id, Weight: nz.Weight()})
		}
		paid, spent := snp04.SpendCap(rate, cp, z.Weight(), applied, dues)
		owed, _ := snp04.PartAmounts(rate, cp, z.Weight(), applied, dues)
		ps := []any{}
		for _, p := range paid {
			ps = append(ps, p.String())
		}
		amounts := []any{}
		for _, o := range owed {
			amounts = append(amounts, []any{hex.EncodeToString(o.Identity[:]), o.Amount.String()})
		}
		return obj{"paid": ps, "spent": spent.String(), "amounts": amounts}, nil
	case "ln_guest":
		rate, err := bigOf(c.Rate)
		if err != nil {
			return nil, err
		}
		carry, err := bigOf(c.Carry)
		if err != nil {
			return nil, err
		}
		z, err := snp01.ParseZBit(c.Z)
		if err != nil {
			return nil, err
		}
		var ws []*big.Int
		for _, s := range c.Shares {
			sz, err := snp01.ParseZBit(s)
			if err != nil {
				return nil, err
			}
			ws = append(ws, sz.Weight())
		}
		pay, rest := snp04.LnGuestPay(rate, z.Weight(), carry, ws)
		return obj{"pay": pay.String(), "rest": rest.String()}, nil
	case "username":
		u, err := snp04.ParseUsername(*c.Input)
		if err != nil {
			var ue *snp04.UsernameError
			if !errors.As(err, &ue) {
				return nil, err
			}
			return obj{"error": snp04.CodeBadUsername, "why": ue.Why, "identity": nil, "key": nil, "name": nil, "worker": nil}, nil
		}
		kinds := map[snp04.IdentityKind]string{snp04.IdentityKey: "key", snp04.IdentityNIP05: "nip05", snp04.IdentityLightning: "ln",
			snp04.IdentityRig: "rig"}
		var key, name any
		if u.Kind == snp04.IdentityKey {
			key = u.Key
		} else {
			name = u.Name
		}
		return obj{"error": nil, "why": nil, "identity": kinds[u.Kind], "key": key, "name": name, "worker": u.Worker}, nil
	case "options":
		opts, err := snp04.ParseOptions(c.Password, c.Known...)
		if err != nil {
			return obj{"error": snp04.CodeBadOption, "options": nil}, nil
		}
		os := []any{}
		for _, o := range opts {
			os = append(os, []any{o.Key, o.Value, o.Critical})
		}
		return obj{"error": nil, "options": os}, nil
	case "rig_auth":
		// A rig-name connection on a server that takes rig names (it knows the option rig) with rig secret
		// rig_secret: the mining.authorize error message, or null when it connects (P3R2-UX-L02).
		opts, err := snp04.ParseOptions(c.Password, snp04.OptionRig)
		if err == nil {
			err = snp04.CheckRig(opts, c.RigSecret)
		}
		if e := snp04.AuthorizeError(err); e != nil {
			return obj{"error": e[1]}, nil
		}
		return obj{"error": nil}, nil

	// ---------------------------------------------------------------- SNP-05
	case "canonical":
		b, err := snp05.CanonicalZapRequest(c.Event)
		if err != nil {
			return obj{"serialization": nil, "description_hash": nil}, nil
		}
		h, _ := snp05.DescriptionHash(c.Event)
		return obj{"serialization": string(b), "description_hash": hex.EncodeToString(h[:])}, nil
	case "zap_request":
		_, err := snp05.ParseZapRequest(c.Event)
		return obj{"valid": err == nil, "error": zapReason(err)}, nil
	case "lnurl_callback":
		return obj{"usable": snp05.CheckCallback(c.Callback) == nil}, nil
	case "check_invoice":
		// The LNURL-pay server and the invoice are harness inputs, not SDK inputs: their numbers must be canonical
		// decimals and the description hash 64 lowercase hex, else the harness fails (as in every SDK's CLI).
		mn, err := harnessDecimal("min_sendable", c.Server.MinSendable)
		if err != nil {
			return nil, err
		}
		mx, err := harnessDecimal("max_sendable", c.Server.MaxSendable)
		if err != nil {
			return nil, err
		}
		srv := &snp05.LNURLPay{MinSendable: mn, MaxSendable: mx, AllowsNostr: c.Server.AllowsNostr, NostrPubkey: c.Server.NostrPubkey}
		inv := &snp05.Invoice{Network: c.Invoice.Network, PaymentHash: c.Invoice.PaymentHash}
		if c.Invoice.Amount != nil {
			if inv.AmountMsat, err = harnessDecimal("invoice amount", *c.Invoice.Amount); err != nil {
				return nil, err
			}
		}
		if !evt.IsHex64(c.Invoice.DescriptionHash) {
			return nil, errors.New("description_hash: not 64 lowercase hex")
		}
		h, _ := hex.DecodeString(c.Invoice.DescriptionHash)
		copy(inv.DescriptionHash[:], h)
		tried := map[string]bool{}
		for _, h := range c.Tried {
			tried[h] = true
		}
		check := snp05.CheckInvoice
		if c.Payout {
			check = snp05.CheckPayoutInvoice
		}
		err = check(c.ZapRequest, srv, inv, c.Network, func(h string) bool { return tried[h] })
		return obj{"pay": err == nil, "error": zapReason(err)}, nil
	case "payout_destination":
		// P3F11-5: the one destination a payout to payee pays at, from its lightning Pay announcement (null: held). An
		// announcement that is not a valid SNP-03 Pay gives none (P3R12-MON-01): the payout is held.
		var pay *snp03.Pay
		if c.Pay != nil {
			if pp, err := snp03.ParsePay(c.Pay); err == nil {
				pay = &pp
			}
		}
		d, ok := snp05.PayoutDestination(c.Payee, pay)
		if !ok {
			return obj{"destination": nil}, nil
		}
		return obj{"destination": d}, nil
	case "bolt11":
		// P3F10-2: a zap receipt's bolt11 read by SNP-05's grammar alone: its amount (null without one) and payment
		// hash, both null when it does not read.
		if c.Bolt11 == nil {
			return nil, errors.New("bolt11: missing")
		}
		b, ok := snp05.ReadBolt11(*c.Bolt11)
		if !ok {
			return obj{"amount_msat": nil, "payment_hash": nil}, nil
		}
		var amount any
		if b.AmountMsat != nil {
			amount = b.AmountMsat.String()
		}
		return obj{"amount_msat": amount, "payment_hash": b.PaymentHash}, nil
	case "zap_receipt":
		// P3F9-1: a kind:9735 read as a reader of payouts reads it; paid is the payment in the form of a
		// judge_payouts zaps entry. The receipt is read from its text as a relay delivers it (SNP-01 §Reading an event,
		// P3R12-ATT-03): a text the strict reader refuses, or one past the created_at bound, is no receipt.
		ev, err := snp01.ReadEvent(c.Receipt)
		if err != nil {
			return obj{"paid": nil, "error": snp05.ErrReceiptInvalid.Reason}, nil
		}
		pz, err := snp05.ReadZapReceipt(&ev)
		if err != nil {
			return obj{"paid": nil, "error": receiptReason(err)}, nil
		}
		tags := []any{}
		for _, t := range pz.Zap.Tags {
			tags = append(tags, strs(t))
		}
		return obj{"paid": obj{"id": pz.Zap.ID, "created_at": pz.Zap.CreatedAt, "signer": pz.Zap.Signer, "p": pz.Zap.Payee,
			"amount": pz.Zap.AmountMsat.String(), "tags": tags, "payment_hash": pz.PaymentHash, "receipt_id": pz.ReceiptID,
			"receipt_pubkey": pz.ReceiptPubkey, "receipt_created_at": pz.ReceiptCreatedAt}, "error": nil}, nil
	case "part":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		rc, err := c.receiptEvent()
		if err != nil {
			return nil, err
		}
		_, err = snp05.ParseReceipt(rc, o)
		var me *snp05.MalformedError
		if err != nil && !errors.As(err, &me) {
			return nil, err
		}
		return obj{"malformed": err != nil}, nil
	case "audit_period":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		var parts []*snp05.Receipt
		for i := range c.Parts {
			r, err := snp05.ParseReceipt(&c.Parts[i], o)
			if err != nil {
				return nil, err
			}
			parts = append(parts, r)
		}
		var found []snp05.Found
		for _, f := range c.Found {
			raw, err := unhex(f.Record)
			if err != nil {
				return nil, err
			}
			found = append(found, snp05.Found{Record: raw, CreatedAt: f.CreatedAt, Minted: f.Minted})
		}
		fs := []any{}
		for _, r := range snp05.AuditPeriod(o, parts, found) {
			fs = append(fs, strs(r.Kinds()))
		}
		return obj{"findings": fs}, nil
	case "equivocation":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		a, err := snp05.ParseReceipt(&c.Pair[0], o)
		if err != nil {
			return nil, err
		}
		b, err := snp05.ParseReceipt(&c.Pair[1], o)
		if err != nil {
			return nil, err
		}
		return obj{"equivocates": snp05.Equivocates(o, a, b)}, nil
	case "plan_settles":
		var owed []snp05.Due
		for _, d := range c.Owed {
			owed = append(owed, snp05.Due{Receipt: d.Receipt, Period: d.Period})
		}
		sent, err := p3Sent(c)
		if err != nil {
			return nil, err
		}
		mn, mx, err := sendable(c)
		if err != nil {
			return nil, err
		}
		ss, rest, held, carried, err := snp05.PlanSettles(owed, sent, &p3Ledger{c: c}, mn, mx)
		if err != nil {
			return planError(err), nil
		}
		tags := []any{}
		for _, s := range ss {
			tags = append(tags, strs(s.Tag()))
		}
		ks := func(ds []snp05.Due) []any {
			out := []any{}
			for _, d := range ds {
				out = append(out, d.Period)
			}
			return out
		}
		return obj{"tags": tags, "rest": ks(rest), "held": ks(held), "carried": ks(carried)}, nil
	case "judge_payouts":
		zaps, err := p3Zaps(c)
		if err != nil {
			return nil, err
		}
		l := &p3Ledger{c: c}
		out, paid := []any{}, new(big.Int)
		for _, v := range snp05.JudgePayouts(zaps, l) {
			e := obj{"id": v.Paid.Zap.ID, "receipt_id": v.Paid.ReceiptID, "receipt": receiptReason(v.Err), "ok": v.Err == nil, "spans": nil, "refused": nil, "paid_msat": v.PaidMsat.String()}
			if v.Err == nil {
				ss := []any{}
				for _, s := range v.Spans {
					ss = append(ss, []any{s.Pot, s.From, s.To})
				}
				e["spans"], e["refused"] = ss, tagRefusals(v.Refused)
			}
			paid.Add(paid, v.PaidMsat)
			out = append(out, e)
		}
		return obj{"verdicts": out, "paid_msat": paid.String()}, nil
	case "judge_ln_payouts":
		zaps, err := p3Zaps(c)
		if err != nil {
			return nil, err
		}
		out, paid := []any{}, new(big.Int)
		for _, v := range snp05.JudgeLnPayouts(zaps, c.Guest, &p3LnLedger{c: c}) {
			e := obj{"id": v.Paid.Zap.ID, "receipt_id": v.Paid.ReceiptID, "receipt": receiptReason(v.Err), "ok": v.Err == nil, "periods": nil, "refused": nil, "paid_msat": v.PaidMsat.String()}
			if v.Err == nil {
				ps := []any{}
				for _, p := range v.Periods {
					ps = append(ps, []any{p.Offer, p.Start, p.End, p.Msat.String()})
				}
				e["periods"], e["refused"] = ps, tagRefusals(v.Refused)
			}
			paid.Add(paid, v.PaidMsat)
			out = append(out, e)
		}
		return obj{"verdicts": out, "paid_msat": paid.String()}, nil
	case "plan_ln_periods":
		sent, err := p3Sent(c)
		if err != nil {
			return nil, err
		}
		var due []snp05.LnDue
		for _, d := range c.LnDue {
			p, err := lnDueOf(d)
			if err != nil {
				return nil, err
			}
			due = append(due, p)
		}
		mn, mx, err := sendable(c)
		if err != nil {
			return nil, err
		}
		ps, rest, held, carried, err := snp05.PlanLnPeriods(due, sent, c.Guest, &p3LnLedger{c: c}, mn, mx)
		if err != nil {
			return planError(err), nil
		}
		list := func(xs []snp05.LnPeriod) []any {
			out := []any{}
			for _, p := range xs {
				out = append(out, []any{p.Offer, p.Start, p.End, p.Msat.String()})
			}
			return out
		}
		return obj{"periods": list(ps), "rest": list(rest), "held": list(held), "carried": list(carried)}, nil

	// ---------------------------------------------------------------- SNP-06
	case "quote":
		p, err := snp03.ParseProvider(c.Announcement)
		if err != nil {
			return nil, err
		}
		o, err := snp06.ParseOrder(c.Order)
		if err != nil {
			return nil, err
		}
		_, qerr := snp06.CheckQuote(c.Quote, &o, snp06.TermsOf(&p), c.Now, c.Margin, c.PaidBefore, maxMsatOf(c.MaxMsat))
		if errors.Is(qerr, snp06.ErrTermsVersion) {
			return nil, qerr
		}
		return quoteOut(qerr), nil
	case "where_to_pay":
		p, err := snp03.ParseProvider(c.Announcement)
		if err != nil {
			return nil, err
		}
		// P3R14-PAR-L04: a Pay announcement that is not valid is none, as payout_destination reads it.
		var pay *snp03.Pay
		if c.Pay != nil {
			if pp, err := snp03.ParsePay(c.Pay); err == nil {
				pay = &pp
			}
		}
		to, err := snp06.WhereToPay(&p, pay)
		if err != nil {
			return obj{"address": nil, "relays": nil}, nil
		}
		return obj{"address": to.Address, "relays": strs(to.Relays)}, nil
	case "payment_script":
		p, err := snp03.ParseProvider(c.Announcement)
		if err != nil {
			return nil, err
		}
		prov, err := snp06.NewProvider(snp06.Config{PubKey: p.PubKey, Services: map[string]snp06.Terms{p.D: snp06.TermsOf(&p)}, QuoteTTL: 600})
		if err != nil {
			return nil, err
		}
		price, err := bigOf(c.Price)
		if err != nil {
			return nil, err
		}
		// N2SF-2: a price the provider refuses (ErrAsk: not positive, over the announced cap, past MaxZapMsat) sends
		// nothing and holds nothing: the outcome is the refusal and whether the order is kept.
		if _, err := prov.Receive(c.Order, c.Now, func(snp06.Decision) (*big.Int, error) { return price, nil }); errors.Is(err, snp06.ErrAsk) {
			_, kept := prov.Get(c.Order.ID)
			return obj{"refused": "ask", "kept": kept}, nil
		} else if err != nil {
			return nil, err
		}
		outcomes := []any{}
		var steps []paymentStep
		if err := json.Unmarshal(c.Steps, &steps); err != nil {
			return nil, err
		}
		for _, s := range steps {
			switch s.Op {
			case "refund":
				var h [32]byte
				if b, err := hex.DecodeString(s.PayHash); err == nil && len(b) == 32 {
					copy(h[:], b)
				}
				res := any("refunded")
				if err := prov.Refunded(h, s.Now); errors.Is(err, snp06.ErrNotHeld) {
					res = "not-held"
				} else if err != nil {
					return nil, err
				}
				outcomes = append(outcomes, []any{res, nil})
				continue
			case "unpaid":
				msgs, err := prov.Unpaid(c.Order.ID, s.Now)
				if err != nil {
					return nil, err
				}
				state := any(nil)
				if len(msgs) > 0 {
					state = string(msgs[0].Status.State)
				}
				outcomes = append(outcomes, []any{"unpaid", state})
				continue
			case "forget":
				if err := prov.Forget(s.Now); err != nil {
					return nil, err
				}
				_, kept := prov.Get(c.Order.ID)
				outcomes = append(outcomes, []any{"forget", kept})
				continue
			case "":
			default:
				return nil, fmt.Errorf("payment step op %q", s.Op)
			}
			amount, err := bigOf(s.Amount)
			if err != nil {
				return nil, err
			}
			received := new(big.Int).Set(amount)
			if s.Received != "" {
				if received, err = bigOf(s.Received); err != nil {
					return nil, err
				}
			}
			settled := &snp05.Settled{AmountMsat: amount, ReceivedMsat: received, SettledAt: s.SettledAt}
			if ph, err := hex.DecodeString(s.PayHash); err == nil && len(ph) == 32 {
				copy(settled.PaymentHash[:], ph)
			}
			if s.Hash != nil {
				h, err := hex.DecodeString(*s.Hash)
				if err != nil || len(h) != 32 {
					return nil, errors.New("hash")
				}
				copy(settled.DescriptionHash[:], h)
			} else if h, err := snp05.DescriptionHash(&s.ZapRequest); err == nil {
				settled.DescriptionHash = h
			}
			msgs, o, err := prov.Payment(&s.ZapRequest, settled, s.Now)
			if err != nil {
				return nil, err
			}
			state := any(nil)
			if len(msgs) > 0 && msgs[0].Status != nil {
				state = string(msgs[0].Status.State)
			}
			outcomes = append(outcomes, []any{o.String(), state})
		}
		e, _ := prov.Get(c.Order.ID)
		heldMsat := []any{}
		for _, r := range prov.Held() {
			heldMsat = append(heldMsat, []any{hex.EncodeToString(r.PaymentHash[:]), r.HeldMsat.String()})
		}
		return obj{"outcomes": outcomes, "held": len(prov.HeldFor(c.Order.ID)), "held_msat": heldMsat, "paid": e.Paid}, nil
	}
	if o, ok, err := p3Legacy(c); ok {
		return o, err
	}
	if o, ok, err := p3SNP08(c); ok {
		return o, err
	}
	return nil, fmt.Errorf("unknown kind %q", c.Kind)
}

func zapReason(err error) any {
	var ze *snp05.ZapError
	if errors.As(err, &ze) {
		return ze.Reason
	}
	if err != nil {
		return err.Error()
	}
	return nil
}

// p3Zaps reads a judge_payouts / judge_ln_payouts case's payments (P3F6-4, P3F7-4), in the order the file lists them
// (the order a reader met them, which the judgement ignores).
func p3Zaps(c *p3Case) ([]snp05.PaidZap, error) {
	var out []snp05.PaidZap
	for _, z := range c.Zaps {
		amount, err := bigOf(z.Amount)
		if err != nil {
			return nil, err
		}
		out = append(out, snp05.PaidZap{Zap: &snp05.ZapRequest{ID: z.ID, CreatedAt: z.CreatedAt, Signer: z.Signer, Payee: z.P, AmountMsat: amount, Tags: z.Tags},
			PaymentHash: z.PaymentHash, ReceiptID: z.ReceiptID, ReceiptPubkey: z.ReceiptPubkey, ReceiptCreatedAt: z.ReceiptCreatedAt})
	}
	return out, nil
}

// planError is a planner's refusal of its input (P3F9-5): {"error": "sent"} for books that are not a wallet's,
// {"error": "books-behind", "receipts": [...], "payments": [...]} for books the ledger cannot read (N2SF-32: the
// receipt ids it lacks and the payment hashes read short, each ascending), {"error": "settles"} for a due list that is
// not the ledger's. Nothing owed is no error.
func planError(err error) obj {
	var bb *snp05.BooksBehindError
	switch {
	case errors.Is(err, snp05.ErrSent):
		return obj{"error": "sent"}
	case errors.As(err, &bb):
		return obj{"error": "books-behind", "receipts": strs(bb.Receipts), "payments": strs(bb.Payments)}
	}
	return obj{"error": "settles"}
}

// receiptReason is a verdict's "receipt" outcome (P3F8-2): null when the payment's zap receipt counts (it is judged),
// otherwise the reason it does not.
func receiptReason(err error) any {
	var r *snp05.ReceiptError
	if errors.As(err, &r) {
		return r.Reason
	}
	return nil
}

// p3Sent reads a plan case's sent payments (P3F8-1): the issuer's own wallet's, each its zap request, payment hash,
// state ("settled", "pending", "failed").
func p3Sent(c *p3Case) ([]snp05.Sent, error) {
	states := map[string]snp05.SentState{"pending": snp05.SentPending, "settled": snp05.SentSettled, "failed": snp05.SentFailed}
	var out []snp05.Sent
	for _, s := range c.Sent {
		amount, err := bigOf(s.Amount)
		if err != nil {
			return nil, err
		}
		st, ok := states[s.State]
		if !ok {
			st = snp05.SentFailed + 1
		}
		out = append(out, snp05.Sent{Zap: &snp05.ZapRequest{ID: s.ID, CreatedAt: s.CreatedAt, Signer: s.Signer, Payee: s.P, AmountMsat: amount, Tags: s.Tags},
			PaymentHash: s.PaymentHash, State: st})
	}
	return out, nil
}

// lnDueOf reads an ln_due entry [offer, start] (P3R10-MON-02: the msat is the ledger's; N2SF-25: so is the end).
func lnDueOf(d []any) (snp05.LnDue, error) {
	if len(d) != 2 {
		return snp05.LnDue{}, fmt.Errorf("ln_due entry %v", d)
	}
	start, err := strconv.ParseUint(fmt.Sprint(d[1]), 10, 64)
	if err != nil {
		return snp05.LnDue{}, fmt.Errorf("ln_due entry %v", d)
	}
	return snp05.LnDue{Offer: fmt.Sprint(d[0]), Start: start}, nil
}

// tagRefusals writes a payout's refused tags as [[index, reason], …] (P3F5-4): the index counts the zap's settles
// (or period) tags from 0.
func tagRefusals(rs []snp05.TagRefusal) []any {
	out := []any{}
	for _, r := range rs {
		out = append(out, []any{r.Index, r.Reason})
	}
	return out
}

// p3Ledger is a judge_payouts case's ledger: receipts by id, msat owed per period of the one offer, and the pot's.
type p3Ledger struct{ c *p3Case }

func (l *p3Ledger) Payee() string { return l.c.Payee }

func (l *p3Ledger) Issuer() string { return l.c.Issuer }

func (l *p3Ledger) ServerKey(k string) bool { return slices.Contains(l.c.ServerKeys, k) }

// p3LnLedger is a judge_ln_payouts case's ledger: ln_owed lists the issuer's ended periods [offer, start, end, msat]
// (consecutive: each next one starts at the previous one's end), the last ended period last. Owed takes those listed
// from start, so it costs what the list does, never what the span does (N2SF-17).
type p3LnLedger struct{ c *p3Case }

func (l *p3LnLedger) Issuer() string { return l.c.Issuer }

func (l *p3LnLedger) ServerKey(k string) bool { return slices.Contains(l.c.ServerKeys, k) }

func (l *p3LnLedger) Owed(offer string, start, end uint64) (*big.Int, bool) {
	sum, at, in := new(big.Int), start, false
	for _, o := range l.c.LnOwed {
		if len(o) != 4 || o[0] != offer {
			continue
		}
		s, _ := strconv.ParseUint(fmt.Sprint(o[1]), 10, 64)
		e, _ := strconv.ParseUint(fmt.Sprint(o[2]), 10, 64)
		if !in && s != start {
			continue
		}
		if s != at || e > end {
			return nil, false
		}
		in = true
		m, _ := new(big.Int).SetString(fmt.Sprint(o[3]), 10)
		sum.Add(sum, m)
		if at = e; at == end {
			return sum, true
		}
	}
	return nil, false
}

// PeriodEnd is the end of the period ln_owed lists starting at start (N2SF-25).
func (l *p3LnLedger) PeriodEnd(offer string, start uint64) (uint64, bool) {
	for _, o := range l.c.LnOwed {
		if len(o) == 4 && o[0] == offer && fmt.Sprint(o[1]) == strconv.FormatUint(start, 10) {
			e, err := strconv.ParseUint(fmt.Sprint(o[2]), 10, 64)
			return e, err == nil
		}
	}
	return 0, false
}

// AllFinal: every period of the span has its final part, but those not_final lists.
func (l *p3Ledger) AllFinal(s snp05.Span) bool {
	for _, p := range l.c.NotFinal {
		if p >= s.From && p <= s.To {
			return false
		}
	}
	return true
}

func (l *p3Ledger) Receipt(id string) (snp05.ReceiptRef, bool) {
	r, ok := l.c.Receipts[id]
	return snp05.ReceiptRef{Offer: r.Offer, Pot: r.Pot, Period: r.Period, Final: r.Final}, ok
}

func (l *p3Ledger) Owed(s snp05.Span) *big.Int {
	if s.Pot {
		v, _ := bigOf(l.c.PotOwed)
		return v
	}
	sum := new(big.Int)
	keys := make([]string, 0, len(l.c.PeriodOwed))
	for k := range l.c.PeriodOwed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, _ := strconv.ParseUint(k, 10, 64)
		if p >= s.From && p <= s.To {
			v, _ := bigOf(l.c.PeriodOwed[k])
			sum.Add(sum, v)
		}
	}
	return sum
}

// maxMsatOf reads a quote case's max_msat, the customer's own limit: "" (absent) is none set; "0" refuses every quote.
func maxMsatOf(s string) *big.Int {
	v, _ := new(big.Int).SetString(s, 10)
	return v
}
