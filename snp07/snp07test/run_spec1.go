package snp07test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// ---------------------------------------------------------------------------------------------------- heartbeat

// HeartbeatInput is a "heartbeat" input: a stream's messages in wire bytes, read in order (Stream.Read).
type HeartbeatInput struct {
	Messages []string `json:"messages"`
}

// HeartbeatJSON is a decoded heartbeat.
type HeartbeatJSON struct {
	TemplateID string `json:"template_id"`
	Height     uint64 `json:"height"`
	Tip        string `json:"tip"`
	TipAge     uint32 `json:"tip_age"`
}

// evalHeartbeat reads each message: kind "template" (its id) or "heartbeat" (its fields and canonical bytes,
// AppendHeartbeat), or the error and whether it reopens the stream.
func evalHeartbeat(raw json.RawMessage) (any, error) {
	in, err := decode[HeartbeatInput](raw)
	if err != nil {
		return nil, err
	}
	var s snp07.Stream
	out := []any{}
	for _, m := range in.Messages {
		var msg snp07v1.Template
		if err := proto.Unmarshal(MustHex(m), &msg); err != nil {
			out = append(out, obj{"kind": nil, "error": "wire", "reopen": false, "template_id": nil, "heartbeat": nil, "canonical": nil})
			continue
		}
		t, h, err := s.Read(&msg)
		o := obj{"kind": nil, "error": nullable(ErrName(err)), "reopen": snp07.Reopens(err), "template_id": nil, "heartbeat": nil, "canonical": nil}
		switch {
		case t != nil:
			o["kind"], o["template_id"] = "template", hx(t.ID)
		case h != nil:
			o["kind"] = "heartbeat"
			o["heartbeat"] = HeartbeatJSON{TemplateID: hx(h.TemplateID), Height: h.Height, Tip: hx(h.Tip[:]), TipAge: h.TipAge}
			o["canonical"] = hx(snp07.AppendHeartbeat(nil, h))
		}
		out = append(out, o)
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------- freshness

// FreshFull is a Full as the stale rules read it.
type FreshFull struct {
	Height uint64 `json:"height"`
	Prev   string `json:"prev"`
	Bits   uint32 `json:"bits"`
}

// FreshHeartbeat is a heartbeat as the stale rules read it.
type FreshHeartbeat struct {
	Height uint64 `json:"height"`
	Tip    string `json:"tip"`
	TipAge uint32 `json:"tip_age"`
}

// FreshTip is a KIND_CONNECTED header another NSP reports (its ChainEvents: a backfilled block or a new tip): its
// identity and the 80-byte header. No height: heights are derived by linking.
type FreshTip struct {
	NSP    string `json:"nsp"`
	Header string `json:"header"`
}

// FreshDisconnect is another NSP's KIND_DISCONNECTED of a block.
type FreshDisconnect struct {
	NSP   string `json:"nsp"`
	Block string `json:"block"`
}

// FreshEvent is one timed event of a "freshness" input (at: unix ms), exactly one of: a Full, an AuxDelta, the
// stream's heartbeat, another NSP's tip, another NSP's disconnect, a reopen of the source, or a question (ask).
type FreshEvent struct {
	At         int64            `json:"at"`
	Full       *FreshFull       `json:"full,omitempty"`
	Delta      bool             `json:"delta,omitempty"`
	Heartbeat  *FreshHeartbeat  `json:"heartbeat,omitempty"`
	Tip        *FreshTip        `json:"tip,omitempty"`
	Disconnect *FreshDisconnect `json:"disconnect,omitempty"`
	Reopen     bool             `json:"reopen,omitempty"`
	Forget     string           `json:"forget,omitempty"` // an NSP no longer followed (its stream closed)
	Ask        bool             `json:"ask,omitempty"`
}

// FreshnessInput is a "freshness" input: the parent chain (its registry record, with the target interval in
// seconds given), the source's first open (unix ms) and its events in arrival order. The outcome lists at each ask
// the stale verdict (a code or null), the unproven one and whether the client may return (clean); each tip report's
// verdict (a code or null); and the proofs of work the shared view hashed in all (pow_checks).
type FreshnessInput struct {
	Chain     string       `json:"chain"`
	Algorithm string       `json:"algorithm"`      // the group's -aux algorithm
	Self      string       `json:"self,omitempty"` // the source's own NSP in the view ("" none)
	Step      uint32       `json:"step,omitempty"` // the chain's per-block retarget factor (0: DefaultRetargetStep)
	Interval  uint64       `json:"interval"`
	Opened    int64        `json:"opened"`
	Events    []FreshEvent `json:"events"`
}

func evalFreshness(raw json.RawMessage) (any, error) {
	in, err := decode[FreshnessInput](raw)
	if err != nil {
		return nil, err
	}
	c, ok := types.Default().Lookup(types.ChainID(in.Chain))
	if !ok {
		return nil, fmt.Errorf("snp07test: no chain %q", in.Chain)
	}
	c.TargetInterval = time.Duration(in.Interval) * time.Second
	f := snp07.NewFreshness(c, in.Algorithm, time.UnixMilli(in.Opened))
	step := in.Step
	if step == 0 {
		step = snp07.DefaultRetargetStep
	}
	view := snp07.NewTips(c, in.Algorithm)
	view.SetRetargetStep(step)
	f.Self(in.Self)
	f.Watch(view, time.UnixMilli(in.Opened))
	stale, unproven, clean, tips := []any{}, []any{}, []any{}, []any{}
	for _, e := range in.Events {
		at := time.UnixMilli(e.At)
		switch {
		case e.Full != nil:
			var p [32]byte
			copy(p[:], MustHex(e.Full.Prev))
			f.Template(e.Full.Height, p, e.Full.Bits, at)
		case e.Heartbeat != nil:
			h := &snp07.Heartbeat{Height: e.Heartbeat.Height, TipAge: e.Heartbeat.TipAge}
			copy(h.Tip[:], MustHex(e.Heartbeat.Tip))
			f.Heartbeat(h, at)
		case e.Tip != nil:
			tips = append(tips, nullable(ErrName(view.Report(e.Tip.NSP, MustHex(e.Tip.Header)))))
			f.Refresh(at)
		case e.Disconnect != nil:
			var b [32]byte
			copy(b[:], MustHex(e.Disconnect.Block))
			view.Disconnect(e.Disconnect.NSP, b)
			f.Refresh(at)
		case e.Reopen:
			f.Reopen(at)
		case e.Forget != "":
			view.Forget(e.Forget)
			f.Refresh(at)
		case e.Ask:
			stale = append(stale, nullable(ErrName(f.Stale(at))))
			unproven = append(unproven, f.Unproven() != nil)
			clean = append(clean, f.Clean(at))
		}
	}
	return obj{"stale": stale, "unproven": unproven, "clean": clean, "tips": tips, "pow_checks": view.PowChecks(), "pooled": view.Pooled()}, nil
}

// ---------------------------------------------------------------------------------------------------- status receipts

// StatusReceiptJSON is a StatusReceipt (state as its enum number).
type StatusReceiptJSON struct {
	ReceiptPubkey string `json:"receipt_pubkey"`
	Announcer     string `json:"announcer"`
	Group         string `json:"group"`
	Submitter     string `json:"submitter"`
	Chain         string `json:"chain"`
	Block         string `json:"block"`
	Height        uint64 `json:"height"`
	State         int32  `json:"state"`
	Reason        string `json:"reason"`
	RecordedAt    uint64 `json:"recorded_at"`
	Sig           string `json:"sig"`
	Tag           string `json:"tag,omitempty"`
	Unknown       string `json:"unknown,omitempty"` // unknown fields' wire bytes, appended to the body
}

// StatusReceiptToJSON converts a status receipt.
func StatusReceiptToJSON(r *snp07v1.StatusReceipt) StatusReceiptJSON {
	b := r.GetBody()
	return StatusReceiptJSON{ReceiptPubkey: hx(b.GetReceiptPubkey()), Announcer: hx(b.GetAnnouncer()), Group: b.GetGroup(),
		Submitter: hx(b.GetSubmitter()), Chain: b.GetChain(), Block: hx(b.GetBlock()), Height: b.GetHeight(),
		State: int32(b.GetState()), Reason: b.GetReason(), RecordedAt: b.GetRecordedAt(), Sig: hx(r.GetSig()), Tag: r.GetTag(),
		Unknown: hx(b.ProtoReflect().GetUnknown())}
}

// StatusReceiptFromJSON converts back.
func StatusReceiptFromJSON(j StatusReceiptJSON) *snp07v1.StatusReceipt {
	b := &snp07v1.StatusBody{ReceiptPubkey: MustHex(j.ReceiptPubkey), Announcer: MustHex(j.Announcer), Group: j.Group,
		Submitter: MustHex(j.Submitter), Chain: j.Chain, Block: MustHex(j.Block), Height: j.Height,
		State: snp07v1.State(j.State), Reason: j.Reason, RecordedAt: j.RecordedAt}
	if j.Unknown != "" {
		b.ProtoReflect().SetUnknown(MustHex(j.Unknown))
	}
	return &snp07v1.StatusReceipt{Body: b, Sig: MustHex(j.Sig), Tag: j.Tag}
}

// BlockStateJSON is the part of a BlockState a status receipt names.
type BlockStateJSON struct {
	Chain  string `json:"chain"`
	Block  string `json:"block"`
	Height uint64 `json:"height"`
	State  int32  `json:"state"`
	Reason string `json:"reason"`
}

// StatusAskedJSON is a StatusAsked (times in unix ms on the NSP's clock).
type StatusAskedJSON struct {
	Submitter  string `json:"submitter"`
	Announcer  string `json:"announcer"`
	Group      string `json:"group"`
	SentAt     uint64 `json:"sent_at"`
	AnsweredAt uint64 `json:"answered_at"`
}

// StatusInput is a "status_receipts" input.
type StatusInput struct {
	Receipt  StatusReceiptJSON `json:"receipt"`
	Versions []AnnouncedJSON   `json:"versions"`
	State    BlockStateJSON    `json:"state"`
	Asked    StatusAskedJSON   `json:"asked"`
}

func evalStatusReceipt(raw json.RawMessage) (any, error) {
	in, err := decode[StatusInput](raw)
	if err != nil {
		return nil, err
	}
	r := StatusReceiptFromJSON(in.Receipt)
	st := &snp07v1.BlockState{Chain: in.State.Chain, Block: MustHex(in.State.Block), Height: in.State.Height,
		State: snp07v1.State(in.State.State), Reason: in.State.Reason}
	a := snp07.StatusAsked{Group: in.Asked.Group, SentAt: in.Asked.SentAt, AnsweredAt: in.Asked.AnsweredAt}
	copy(a.Submitter[:], MustHex(in.Asked.Submitter))
	copy(a.Announcer[:], MustHex(in.Asked.Announcer))
	o := obj{"canonical": nil, "digest": nil, "valid": nullable(ErrName(snp07.VerifyStatus(r, AnnouncedFromJSON(in.Versions)))),
		"names": nullable(ErrName(snp07.StatusNames(r, st, &a)))}
	if enc, err := snp07.StatusBytes(r.GetBody()); err == nil {
		d := sha256.Sum256(enc)
		o["canonical"], o["digest"] = hx(enc), hx(d[:])
	}
	return o, nil
}

// ---------------------------------------------------------------------------------------------------- payment receipts

// PaymentReceiptJSON is a PaymentReceipt (held_reason as its enum number; amounts and times as decimal strings).
type PaymentReceiptJSON struct {
	ReceiptPubkey string `json:"receipt_pubkey"`
	Announcer     string `json:"announcer"`
	Group         string `json:"group"`
	Key           string `json:"key"`
	OrderID       string `json:"order_id"`
	PaymentHash   string `json:"payment_hash"`
	Announcement  string `json:"announcement"`
	Msat          U64    `json:"msat"`
	ReceivedMsat  U64    `json:"received_msat"`
	SettledAt     U64    `json:"settled_at"`
	Seconds       U64    `json:"seconds"`
	HeldMsat      U64    `json:"held_msat"`
	HeldReason    int32  `json:"held_reason"`
	OverpaidMsat  U64    `json:"overpaid_msat"`
	Surplus       bool   `json:"surplus"`
	PaidUntil     U64    `json:"paid_until"`
	BookedAt      U64    `json:"booked_at"`
	Sig           string `json:"sig"`
	Tag           string `json:"tag,omitempty"`
	Unknown       string `json:"unknown,omitempty"`
}

// PaymentReceiptToJSON converts a payment receipt.
func PaymentReceiptToJSON(r *snp07v1.PaymentReceipt) PaymentReceiptJSON {
	b := r.GetBody()
	return PaymentReceiptJSON{ReceiptPubkey: hx(b.GetReceiptPubkey()), Announcer: hx(b.GetAnnouncer()), Group: b.GetGroup(),
		Key: hx(b.GetKey()), OrderID: hx(b.GetOrderId()), PaymentHash: hx(b.GetPaymentHash()), Announcement: b.GetAnnouncement(),
		Msat: U64(b.GetMsat()), ReceivedMsat: U64(b.GetReceivedMsat()), SettledAt: U64(b.GetSettledAt()), Seconds: U64(b.GetSeconds()),
		HeldMsat: U64(b.GetHeldMsat()), HeldReason: int32(b.GetHeldReason()), OverpaidMsat: U64(b.GetOverpaidMsat()),
		Surplus: b.GetSurplus(), PaidUntil: U64(b.GetPaidUntil()), BookedAt: U64(b.GetBookedAt()), Sig: hx(r.GetSig()), Tag: r.GetTag(),
		Unknown: hx(b.ProtoReflect().GetUnknown())}
}

// PaymentReceiptFromJSON converts back.
func PaymentReceiptFromJSON(j PaymentReceiptJSON) *snp07v1.PaymentReceipt {
	b := &snp07v1.PaymentBody{ReceiptPubkey: MustHex(j.ReceiptPubkey), Announcer: MustHex(j.Announcer), Group: j.Group,
		Key: MustHex(j.Key), OrderId: MustHex(j.OrderID), PaymentHash: MustHex(j.PaymentHash), Announcement: j.Announcement,
		Msat: uint64(j.Msat), ReceivedMsat: uint64(j.ReceivedMsat), SettledAt: uint64(j.SettledAt), Seconds: uint64(j.Seconds),
		HeldMsat: uint64(j.HeldMsat), HeldReason: snp07v1.HeldReason(j.HeldReason), OverpaidMsat: uint64(j.OverpaidMsat),
		Surplus: j.Surplus, PaidUntil: uint64(j.PaidUntil), BookedAt: uint64(j.BookedAt)}
	if j.Unknown != "" {
		b.ProtoReflect().SetUnknown(MustHex(j.Unknown))
	}
	return &snp07v1.PaymentReceipt{Body: b, Sig: MustHex(j.Sig), Tag: j.Tag}
}

// InvoiceJSON is an OrderInvoice.
type InvoiceJSON struct {
	PaymentHash  string `json:"payment_hash"`
	Announcement string `json:"announcement"`
	Msat         U64    `json:"msat"`
}

// PaidOrderJSON is a PaidOrder.
type PaidOrderJSON struct {
	Key       string        `json:"key"`
	Announcer string        `json:"announcer"`
	Group     string        `json:"group"`
	OrderID   string        `json:"order_id"`
	Invoices  []InvoiceJSON `json:"invoices"`
}

// PaymentReceiptInput is a "payment_receipts" input.
type PaymentReceiptInput struct {
	Receipt  PaymentReceiptJSON `json:"receipt"`
	Versions []AnnouncedJSON    `json:"versions"`
	Order    PaidOrderJSON      `json:"order"`
}

func evalPaymentReceipt(raw json.RawMessage) (any, error) {
	in, err := decode[PaymentReceiptInput](raw)
	if err != nil {
		return nil, err
	}
	r := PaymentReceiptFromJSON(in.Receipt)
	o := snp07.PaidOrder{Group: in.Order.Group}
	copy(o.Key[:], MustHex(in.Order.Key))
	copy(o.Announcer[:], MustHex(in.Order.Announcer))
	copy(o.OrderID[:], MustHex(in.Order.OrderID))
	for _, v := range in.Order.Invoices {
		iv := snp07.OrderInvoice{Announcement: v.Announcement, Msat: uint64(v.Msat)}
		copy(iv.PaymentHash[:], MustHex(v.PaymentHash))
		o.Invoices = append(o.Invoices, iv)
	}
	out := obj{"canonical": nil, "digest": nil, "valid": nullable(ErrName(snp07.VerifyPayment(r, AnnouncedFromJSON(in.Versions)))),
		"names": nullable(ErrName(snp07.PaymentNames(r, &o)))}
	if enc, err := snp07.PaymentBytes(r.GetBody()); err == nil {
		d := sha256.Sum256(enc)
		out["canonical"], out["digest"] = hx(enc), hx(d[:])
	}
	return out, nil
}
