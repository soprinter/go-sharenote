package snp07test

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// ---------------------------------------------------------------------------------------------------- order fit

// OrderJSON is an Order.
type OrderJSON struct {
	Now        U64    `json:"now"`
	CapSeconds U64    `json:"cap_seconds"`
	PaidUntil  U64    `json:"paid_until"`
	Expected   U64    `json:"expected"`
	PriceMsat  U64    `json:"price_msat"`
	MinHours   uint32 `json:"min_hours"`
	Msat       U64    `json:"msat"`
	Version    string `json:"version"`
	Next       string `json:"next"`
	NextFrom   U64    `json:"next_from"`
}

func evalOrderFit(raw json.RawMessage) (any, error) {
	in, err := decode[OrderJSON](raw)
	if err != nil {
		return nil, err
	}
	f := snp07.OrderFit(snp07.Order{Now: uint64(in.Now), CapSeconds: uint64(in.CapSeconds), PaidUntil: uint64(in.PaidUntil),
		Expected: uint64(in.Expected), PriceMsat: uint64(in.PriceMsat), MinHours: in.MinHours, Msat: uint64(in.Msat),
		Version: in.Version, Next: in.Next, NextFrom: uint64(in.NextFrom)})
	return obj{"kind": string(f.Kind), "paid": U64(f.Paid), "hours": U64(f.Hours), "renew_from": U64(f.RenewFrom)}, nil
}

// ---------------------------------------------------------------------------------------------------- credits

// VersionJSON is a Version.
type VersionJSON struct {
	ID          string `json:"id"`
	CreatedAt   U64    `json:"created_at"`
	EffectiveAt U64    `json:"effective_at"`
	Hourly      bool   `json:"hourly"`
	PriceMsat   U64    `json:"price_msat"`
	MinHours    uint32 `json:"min_hours"`
}

// CreditNextJSON is a Next in the credits section.
type CreditNextJSON struct {
	Announcement string `json:"announcement"`
	From         U64    `json:"from"`
}

// ZapJSON is a ZapRecord.
type ZapJSON struct {
	SettledAt U64 `json:"settled_at"`
	Seconds   U64 `json:"seconds"`
}

// NextJSON is a Next.
type NextJSON struct {
	Announcement string `json:"announcement"`
	From         uint64 `json:"from"`
}

// EntJSON is an Entitlement.
type EntJSON struct {
	Announcement string          `json:"announcement"`
	PaidUntil    U64             `json:"paid_until"`
	Next         *CreditNextJSON `json:"next"`
}

// AccountJSON is an Account.
type AccountJSON struct {
	Ent       *EntJSON            `json:"entitlement"`
	CreditSeq U64                 `json:"credit_seq"`
	Carry     U64                 `json:"carry"`
	Zaps      []ZapJSON           `json:"zaps"`
	GraceUsed map[string]U64      `json:"grace_used"`
	Payments  []PaymentRecordJSON `json:"payments"`
	Orders    []OrderRecordJSON   `json:"orders,omitempty"` // absent when none
}

// OrderRecordJSON is an OrderRecord: an order the account booked.
type OrderRecordJSON struct {
	Order     string `json:"order"`
	SettledAt U64    `json:"settled_at"`
}

// PaymentRecordJSON is a PaymentRecord: a payment hash the account took.
type PaymentRecordJSON struct {
	Hash      string `json:"hash"`
	SettledAt U64    `json:"settled_at"`
}

func accountFromJSON(j AccountJSON) snp07.Account {
	a := snp07.Account{CreditSeq: uint64(j.CreditSeq), Carry: uint64(j.Carry), GraceUsed: map[string]uint64{}}
	for _, z := range j.Zaps {
		a.Zaps = append(a.Zaps, snp07.ZapRecord{SettledAt: uint64(z.SettledAt), Seconds: uint64(z.Seconds)})
	}
	for k, v := range j.GraceUsed {
		a.GraceUsed[k] = uint64(v)
	}
	for _, r := range j.Payments {
		pr := snp07.PaymentRecord{SettledAt: uint64(r.SettledAt)}
		copy(pr.Hash[:], MustHex(r.Hash))
		a.Payments = append(a.Payments, pr)
	}
	for _, r := range j.Orders {
		or := snp07.OrderRecord{SettledAt: uint64(r.SettledAt)}
		copy(or.Order[:], MustHex(r.Order))
		a.Orders = append(a.Orders, or)
	}
	if j.Ent != nil {
		a.Ent = &snp07.Entitlement{Announcement: j.Ent.Announcement, PaidUntil: uint64(j.Ent.PaidUntil)}
		if j.Ent.Next != nil {
			a.Ent.Next = &snp07.Next{Announcement: j.Ent.Next.Announcement, From: uint64(j.Ent.Next.From)}
		}
	}
	return a
}

func accountToJSON(a snp07.Account) AccountJSON {
	j := AccountJSON{CreditSeq: U64(a.CreditSeq), Carry: U64(a.Carry), Zaps: []ZapJSON{}, GraceUsed: map[string]U64{}, Payments: []PaymentRecordJSON{}}
	for _, r := range a.Payments {
		j.Payments = append(j.Payments, PaymentRecordJSON{Hash: hx(r.Hash[:]), SettledAt: U64(r.SettledAt)})
	}
	for _, z := range a.Zaps {
		j.Zaps = append(j.Zaps, ZapJSON{SettledAt: U64(z.SettledAt), Seconds: U64(z.Seconds)})
	}
	for _, r := range a.Orders {
		j.Orders = append(j.Orders, OrderRecordJSON{Order: hx(r.Order[:]), SettledAt: U64(r.SettledAt)})
	}
	for k, v := range a.GraceUsed {
		j.GraceUsed[k] = U64(v)
	}
	if a.Ent != nil {
		j.Ent = &EntJSON{Announcement: a.Ent.Announcement, PaidUntil: U64(a.Ent.PaidUntil)}
		if a.Ent.Next != nil {
			j.Ent.Next = &CreditNextJSON{Announcement: a.Ent.Next.Announcement, From: U64(a.Ent.Next.From)}
		}
	}
	return j
}

// PaymentJSON is a Payment.
type PaymentJSON struct {
	Hash         string `json:"hash"`
	Msat         U64    `json:"msat"`
	ReceivedMsat U64    `json:"received_msat"`
	SettledAt    U64    `json:"settled_at"`
	Version      string `json:"version"`
	Order        string `json:"order,omitempty"` // 32 hex; absent: none
}

// CreditStep is one payment credited at now under cap.
type CreditStep struct {
	Payment PaymentJSON `json:"payment"`
	Now     U64         `json:"now"`
	Cap     U64         `json:"cap_seconds"`
}

// CreditsInput is a "credits" input: a group's versions, the auto-acceptable pairs (old, newer), the account and
// the payments credited in order.
type CreditsInput struct {
	Versions []VersionJSON `json:"versions"`
	Auto     [][2]string   `json:"auto_acceptable"`
	Account  AccountJSON   `json:"account"`
	Steps    []CreditStep  `json:"steps"`
}

// HeldName is a held reason's name in vectors: the enum name without its prefix, lowercase, hyphenated.
func HeldName(r snp07v1.HeldReason) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(r.String(), "HELD_REASON_")), "_", "-")
}

func evalCredits(raw json.RawMessage) (any, error) {
	in, err := decode[CreditsInput](raw)
	if err != nil {
		return nil, err
	}
	book := snp07.Book{AutoAcceptable: func(old, newer string) bool {
		for _, p := range in.Auto {
			if p[0] == old && p[1] == newer {
				return true
			}
		}
		return false
	}}
	for _, v := range in.Versions {
		book.Versions = append(book.Versions, snp07.Version{ID: v.ID, CreatedAt: uint64(v.CreatedAt), EffectiveAt: uint64(v.EffectiveAt),
			Hourly: v.Hourly, PriceMsat: uint64(v.PriceMsat), MinHours: v.MinHours})
	}
	acc := accountFromJSON(in.Account)
	out := []any{}
	for _, s := range in.Steps {
		p := snp07.Payment{Msat: uint64(s.Payment.Msat), ReceivedMsat: uint64(s.Payment.ReceivedMsat), SettledAt: uint64(s.Payment.SettledAt), Version: s.Payment.Version}
		copy(p.Hash[:], MustHex(s.Payment.Hash))
		copy(p.Order[:], MustHex(s.Payment.Order))
		r, err := snp07.Credit(acc, p, book, uint64(s.Now), uint64(s.Cap))
		o := obj{"credited": r.Credited, "seconds": U64(r.Seconds), "uncredited_msat": U64(r.UncreditedMsat), "surplus": r.Surplus,
			"error": nullable(ErrName(err)), "held": nil, "excess": nil, "account": accountToJSON(r.Account)}
		if x := r.Excess; x != nil {
			o["excess"] = obj{"reason": HeldName(x.Reason), "msat": U64(x.Msat), "listed": x.Listed}
		}
		if h := r.Held; h != nil {
			by := ""
			if h.SupersededBy != nil {
				by = h.SupersededBy.ID
			}
			o["held"] = obj{"reason": HeldName(h.Reason), "msat": U64(h.Msat), "superseded_by": nullable(by),
				"cap_seconds": U64(h.CapSeconds), "listed": h.Listed, "whole": h.WholePayment}
		}
		acc = r.Account
		out = append(out, o)
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------- prepaid

// PrepaidJSON is a Prepaid (credits of the zap and manual cases, held entries in lightning msat).
type PrepaidJSON struct {
	Announcement string       `json:"announcement"`
	PaidUntil    uint64       `json:"paid_until"`
	Next         *NextJSON    `json:"next"`
	GraceUntil   uint64       `json:"grace_until"`
	CreditSeq    uint64       `json:"credit_seq"`
	Credits      []CreditJSON `json:"credits"`
	Held         []HeldJSON   `json:"held"`
	Carry        uint64       `json:"carry"`
}

// CreditJSON is a CreditEntry: zap (payment hash) or manual (reason + payment hash).
type CreditJSON struct {
	CreditSeq      uint64 `json:"credit_seq"`
	Zap            string `json:"zap,omitempty"`
	ManualReason   string `json:"manual_reason,omitempty"`
	ManualHash     string `json:"manual_hash,omitempty"`
	SettledAt      uint64 `json:"settled_at"`
	Seconds        int64  `json:"seconds"`
	UncreditedMsat uint64 `json:"uncredited_msat"`
}

// HeldJSON is a HeldPayment.
type HeldJSON struct {
	PaymentHash string `json:"payment_hash"`
	Msat        uint64 `json:"msat"`
	Reason      int32  `json:"reason"`
	HeldAt      uint64 `json:"held_at"`
	SettledAt   uint64 `json:"settled_at"`
	CapSeconds  uint64 `json:"cap_seconds"`
}

// PrepaidFromJSON converts a Prepaid.
func PrepaidFromJSON(j PrepaidJSON) *snp07v1.Prepaid {
	p := &snp07v1.Prepaid{Announcement: j.Announcement, PaidUntil: j.PaidUntil, GraceUntil: j.GraceUntil,
		CreditSeq: j.CreditSeq, Carry: j.Carry}
	if j.Next != nil {
		p.Next = &snp07v1.NextVersion{Announcement: j.Next.Announcement, From: j.Next.From}
	}
	for _, c := range j.Credits {
		e := &snp07v1.CreditEntry{CreditSeq: c.CreditSeq, SettledAt: c.SettledAt, Seconds: c.Seconds, UncreditedMsat: c.UncreditedMsat}
		if c.Zap != "" {
			e.Source = &snp07v1.CreditEntry_Zap{Zap: &snp07v1.ZapCredit{PaymentHash: MustHex(c.Zap)}}
		} else {
			e.Source = &snp07v1.CreditEntry_Manual{Manual: &snp07v1.ManualCredit{Reason: c.ManualReason, PaymentHash: MustHex(c.ManualHash)}}
		}
		p.Credits = append(p.Credits, e)
	}
	for _, h := range j.Held {
		p.Held = append(p.Held, &snp07v1.HeldPayment{PaymentHash: MustHex(h.PaymentHash),
			Amount: types.LightningMsat(h.Msat).Proto(), Reason: snp07v1.HeldReason(h.Reason), HeldAt: h.HeldAt,
			SettledAt: h.SettledAt, CapSeconds: h.CapSeconds})
	}
	return p
}

// ---------------------------------------------------------------------------------------------------- adjustments

// AdjustInput is an "adjust" input: an adjustment event over body bytes, checked for announcer and operators.
type AdjustInput struct {
	Event     json.RawMessage `json:"event"`
	Body      string          `json:"body"`
	Announcer string          `json:"announcer"`
	Operators []string        `json:"operators"`
}

// AdjustmentBodyJSON is an AdjustmentBody.
type AdjustmentBodyJSON struct {
	AdjustID  string      `json:"adjust_id"`
	Key       string      `json:"key"`
	Group     string      `json:"group"`
	Prepaid   PrepaidJSON `json:"prepaid"`
	CreditSeq uint64      `json:"credit_seq"`
	Reason    string      `json:"reason"`
	CreatedAt uint64      `json:"created_at"`
	Previous  uint64      `json:"previous_paid_until"`
	Seconds   int64       `json:"seconds"`
	// Counterpart is a transfer's other key, 64 hex ("" for a decrease; omitted then).
	Counterpart string `json:"counterpart,omitempty"`
}

// BodyFromJSON converts an AdjustmentBody.
func BodyFromJSON(j AdjustmentBodyJSON) *snp07v1.AdjustmentBody {
	return &snp07v1.AdjustmentBody{AdjustId: j.AdjustID, Key: MustHex(j.Key), Group: j.Group,
		Entitlement: &snp07v1.AdjustmentBody_Prepaid{Prepaid: PrepaidFromJSON(j.Prepaid)},
		CreditSeq:   j.CreditSeq, Reason: j.Reason, CreatedAt: j.CreatedAt, PreviousPaidUntil: j.Previous, Seconds: j.Seconds,
		Counterpart: MustHex(j.Counterpart)}
}

// TransferRequestInput is a "transfer_request" input: the event, the announcer and the operator's now (unix s).
type TransferRequestInput struct {
	Event     json.RawMessage `json:"event"`
	Announcer string          `json:"announcer"`
	Now       uint64          `json:"now"`
}

func evalTransferRequest(raw json.RawMessage) (any, error) {
	in, err := decode[TransferRequestInput](raw)
	if err != nil {
		return nil, err
	}
	var ev nip01.Event
	if err := json.Unmarshal(in.Event, &ev); err != nil {
		return nil, err
	}
	r, err := snp07.VerifyTransferRequest(&ev, in.Announcer, time.Unix(int64(in.Now), 0))
	o := obj{"error": nullable(ErrName(err)), "from": nil, "to": nil, "id": nil}
	if err == nil {
		o["from"], o["to"], o["id"] = hex.EncodeToString(r.From[:]), hex.EncodeToString(r.To[:]), r.ID
	}
	return o, nil
}

func evalAdjust(raw json.RawMessage) (any, error) {
	in, err := decode[AdjustInput](raw)
	if err != nil {
		return nil, err
	}
	var ev nip01.Event
	if err := json.Unmarshal(in.Event, &ev); err != nil {
		return nil, err
	}
	b, err := snp07.VerifyAdjustment(&ev, MustHex(in.Body), in.Announcer, in.Operators)
	o := obj{"error": nullable(ErrName(err)), "adjust_id": nil, "credit_seq": nil}
	if err == nil {
		o["adjust_id"], o["credit_seq"] = b.GetAdjustId(), b.GetCreditSeq()
	}
	return o, nil
}

// AdjustCheckInput is an "adjust_check" input: the held credit_seq, the entry carrying the adjustment, the body,
// now and the version order (oldest first).
type AdjustCheckInput struct {
	HeldCreditSeq uint64             `json:"held_credit_seq"`
	Entry         PrepaidJSON        `json:"entry"`
	Body          AdjustmentBodyJSON `json:"body"`
	Now           uint64             `json:"now"`
	Order         []string           `json:"order"`
}

func evalAdjustCheck(raw json.RawMessage) (any, error) {
	in, err := decode[AdjustCheckInput](raw)
	if err != nil {
		return nil, err
	}
	order := func(a, b string) int { return indexOf(in.Order, a) - indexOf(in.Order, b) }
	body := BodyFromJSON(in.Body)
	canon, err := snp07.AdjustmentBytes(body)
	o := obj{"verdict": string(snp07.CheckAdjustment(in.HeldCreditSeq, PrepaidFromJSON(in.Entry), body, in.Now, order)),
		"body": nil}
	if err == nil {
		o["body"] = hex.EncodeToString(canon)
	}
	return o, nil
}

func indexOf(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}

// FoldInput is a "fold" input.
type FoldInput struct {
	Held  PrepaidJSON `json:"held"`
	Entry PrepaidJSON `json:"entry"`
	Now   uint64      `json:"now"`
}

func evalFold(raw json.RawMessage) (any, error) {
	in, err := decode[FoldInput](raw)
	if err != nil {
		return nil, err
	}
	e := snp07.Entitlement{Announcement: in.Held.Announcement, PaidUntil: in.Held.PaidUntil}
	if in.Held.Next != nil {
		e.Next = &snp07.Next{Announcement: in.Held.Next.Announcement, From: in.Held.Next.From}
	}
	folded := e.Fold(in.Now)
	return obj{"is_fold": snp07.IsFold(PrepaidFromJSON(in.Held), PrepaidFromJSON(in.Entry), in.Now),
		"folds_at_now": folded, "announcement": e.Announcement}, nil
}

// DigestEntry is one live entry.
type DigestEntry struct {
	Key     string      `json:"key"`
	Group   string      `json:"group"`
	Prepaid PrepaidJSON `json:"prepaid"`
}

// DigestInput is a "digest" input: live entries, then the index of one removed.
type DigestInput struct {
	Entries []DigestEntry `json:"entries"`
	Remove  int           `json:"remove"`
}

func evalDigest(raw json.RawMessage) (any, error) {
	in, err := decode[DigestInput](raw)
	if err != nil {
		return nil, err
	}
	var d snp07.StateDigest
	hs := []any{}
	var removed [32]byte
	for i, e := range in.Entries {
		var key [32]byte
		copy(key[:], MustHex(e.Key))
		p := PrepaidFromJSON(e.Prepaid)
		canon, err := snp07.Canonical(p)
		if err != nil {
			return nil, err
		}
		h, err := snp07.EntryHash(key, e.Group, p)
		if err != nil {
			return nil, err
		}
		d.Add(h)
		if i == in.Remove {
			removed = h
		}
		hs = append(hs, obj{"prepaid": hx(canon), "hash": hx(h[:])})
	}
	full := d
	d.Remove(removed)
	return obj{"entries": hs, "digest": hx(full[:]), "after_remove": hx(d[:])}, nil
}

// ---------------------------------------------------------------------------------------------------- zaps

// ZapInput is a "zap" input: build the tags of an access zap request, and read tags back.
type ZapInput struct {
	Announcer string     `json:"announcer"`
	Version   string     `json:"version"`
	Group     string     `json:"group"`
	Order     string     `json:"order"`
	Msat      uint64     `json:"msat"`
	ZapRelays []string   `json:"zap_relays"`
	Own       []string   `json:"own_relays"`
	Read      [][]string `json:"read"` // tags to read back; null: the built ones
}

func evalZap(raw json.RawMessage) (any, error) {
	in, err := decode[ZapInput](raw)
	if err != nil {
		return nil, err
	}
	tags := snp07.AccessZapTags(in.Announcer, in.Version, in.Group, in.Order, in.Msat, in.ZapRelays, in.Own)
	read := in.Read
	if read == nil {
		read = tags
	}
	zt, err := snp07.AccessZapTarget(read, in.Announcer)
	o := obj{"tags": tags, "e": nil, "group": nil, "order": nil, "error": nullable(ErrName(err))}
	if err == nil {
		o["e"], o["group"], o["order"] = zt.Version, zt.Group, snp07.OrderIDHex(zt.Order)
	}
	return o, nil
}

// ---------------------------------------------------------------------------------------------------- refusals

// RefusalInput is a "refusals" input.
type RefusalInput struct {
	Code     string            `json:"code"`
	Metadata map[string]string `json:"metadata"`
	Features []string          `json:"features"`
	Method   string            `json:"method,omitempty"`
	Own      *string           `json:"own,omitempty"` // SubmitBlock: the client's own check's refusal code ("" none)
}

func evalRefusal(raw json.RawMessage) (any, error) {
	in, err := decode[RefusalInput](raw)
	if err != nil {
		return nil, err
	}
	r := snp07.NewRefusal(in.Code, "x")
	r.Metadata = in.Metadata
	st := r.GRPCStatus()
	back, err := snp07.ParseRefusal(st.Err())
	if err != nil {
		return nil, err
	}
	o := obj{"class": string(snp07.ClassOf(in.Code, in.Metadata)), "grpc": int(st.Code()),
		"downgrade": snp07.Downgrade(in.Code, in.Features), "round_trip": back.Code == in.Code}
	if in.Method != "" {
		re := snp07.ReactionOf(in.Method, in.Code, in.Metadata)
		if in.Own != nil {
			re = snp07.SubmitReactionOf(in.Code, in.Metadata, *in.Own)
		}
		o["reaction"] = obj{"class": string(re.Class), "resubmit": re.Resubmit, "retry_after": re.RetryAfter}
	}
	return o, nil
}
