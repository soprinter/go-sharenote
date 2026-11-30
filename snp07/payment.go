package snp07

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// PaymentTag opens a payment receipt's canonical encoding (SNP-07 §Payment receipts).
const PaymentTag = "snp07-payment-v1"

// OrderIDSize is the size of an order id: 16 random bytes, 32 lowercase hex characters in a zap request.
const OrderIDSize = 16

// ErrPaymentOther is a valid payment receipt that does not count for the order: another key, announcer, group or
// order, a payment hash that is none of its invoices, or another version or amount. The order is still waiting.
var ErrPaymentOther = errors.New("snp07: the payment receipt names another order, key, invoice or amount")

// heldFits reports whether a held reason fits its held msat: unset exactly when nothing is held, else
// version-superseded, over-cap or next-pending.
func heldFits(r snp07v1.HeldReason, msat uint64) bool {
	switch r {
	case snp07v1.HeldReason_HELD_REASON_UNSPECIFIED:
		return msat == 0
	case snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED, snp07v1.HeldReason_HELD_REASON_OVER_CAP,
		snp07v1.HeldReason_HELD_REASON_NEXT_PENDING:
		return msat > 0
	case snp07v1.HeldReason_HELD_REASON_UNMAPPABLE, snp07v1.HeldReason_HELD_REASON_OVERPAID:
		return false // an unmappable payment has no receipt; the excess has its own field
	}
	return false
}

// AppendPaymentBytes appends a payment body's canonical encoding (SNP-07 §Payment receipts) to dst. A body with an
// unknown field, a field of the wrong size or a held_reason that does not fit held_msat has none: ErrReceiptShape.
func AppendPaymentBytes(dst []byte, b *snp07v1.PaymentBody) ([]byte, error) {
	if b == nil || len(b.ProtoReflect().GetUnknown()) > 0 || !heldFits(b.GetHeldReason(), b.GetHeldMsat()) {
		return dst, ErrReceiptShape
	}
	out, all := append(dst, PaymentTag...), true
	var ok bool
	out, ok = appendFixed(out, b.GetReceiptPubkey(), 32)
	all = all && ok
	out, ok = appendFixed(out, b.GetAnnouncer(), 32)
	all = all && ok
	out, ok = appendStr(out, []byte(b.GetGroup()))
	all = all && ok
	out, ok = appendFixed(out, b.GetKey(), 32)
	all = all && ok
	out, ok = appendFixed(out, b.GetOrderId(), OrderIDSize)
	all = all && ok
	out, ok = appendFixed(out, b.GetPaymentHash(), 32)
	all = all && ok
	out, ok = appendStr(out, []byte(b.GetAnnouncement()))
	all = all && ok
	for _, v := range []uint64{b.GetMsat(), b.GetReceivedMsat(), b.GetSettledAt(), b.GetSeconds(), b.GetHeldMsat(),
		uint64(b.GetHeldReason()), b.GetOverpaidMsat()} {
		out = binary.BigEndian.AppendUint64(out, v)
	}
	var s uint64
	if b.GetSurplus() {
		s = 1
	}
	out = binary.BigEndian.AppendUint64(out, s)
	out = binary.BigEndian.AppendUint64(out, b.GetPaidUntil())
	out = binary.BigEndian.AppendUint64(out, b.GetBookedAt())
	if !all {
		return dst, ErrReceiptShape
	}
	return out, nil
}

// PaymentBytes is AppendPaymentBytes into a new slice.
func PaymentBytes(b *snp07v1.PaymentBody) ([]byte, error) {
	return AppendPaymentBytes(make([]byte, 0, 320), b)
}

// PaymentDigest is SHA-256 of PaymentBytes: what a payment receipt's sig signs.
func PaymentDigest(b *snp07v1.PaymentBody) ([32]byte, error) {
	var buf [384]byte
	enc, err := AppendPaymentBytes(buf[:0], b)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(enc), nil
}

// SignPayment signs a payment body; body.receipt_pubkey must be the signer's key. An NSP signs once, when it books
// the payment.
func (s *ReceiptSigner) SignPayment(body *snp07v1.PaymentBody) (*snp07v1.PaymentReceipt, error) {
	if !bytes.Equal(body.GetReceiptPubkey(), s.pub[:]) {
		return nil, fmt.Errorf("%w: receipt_pubkey is not the signing key's", ErrReceiptShape)
	}
	d, err := PaymentDigest(body)
	if err != nil {
		return nil, err
	}
	sig, err := s.signDigest(d)
	if err != nil {
		return nil, err
	}
	return &snp07v1.PaymentReceipt{Body: body, Sig: sig}, nil
}

// SignPayment signs body with the receipt key sk.
func SignPayment(body *snp07v1.PaymentBody, sk *crypto.PrivateKey) (*snp07v1.PaymentReceipt, error) {
	return NewReceiptSigner(sk).SignPayment(body)
}

// VerifyPayment checks that a payment receipt is valid (SNP-07 §Payment receipts): its tag "" or snp07-payment-v1
// (any other is ErrReceiptVersion, checked first), the body has its encoding, the key is listed at booked_at and sig
// verifies.
func VerifyPayment(r *snp07v1.PaymentReceipt, versions []AnnouncedVersion) error {
	if t := r.GetTag(); t != "" && t != PaymentTag {
		return ErrReceiptVersion
	}
	b := r.GetBody()
	d, err := PaymentDigest(b)
	if err != nil {
		return err
	}
	return verifySigned(versions, b.GetAnnouncer(), b.GetReceiptPubkey(), b.GetGroup(), b.GetBookedAt(), d, r.GetSig())
}

// OrderInvoice is one invoice of an order: its payment hash and its zap request's version (e) and amount.
type OrderInvoice struct {
	PaymentHash  [32]byte
	Announcement string
	Msat         uint64
}

// PaidOrder is a renewal a client paid for (SNP-07 §Paying): its key, the NSP's announcer, the group, the order id and
// every invoice it issued under it (a retry after an expired invoice adds one).
type PaidOrder struct {
	Key       [32]byte
	Announcer [32]byte
	Group     string
	OrderID   [OrderIDSize]byte
	Invoices  []OrderInvoice
}

// PaymentNames checks that a payment receipt counts for the order (SNP-07 §Payment receipts): key, announcer, group
// and order id the order's, the payment hash one of its invoices, and that invoice's version and amount — else
// ErrPaymentOther.
func PaymentNames(r *snp07v1.PaymentReceipt, o *PaidOrder) error {
	b := r.GetBody()
	if !bytes.Equal(b.GetKey(), o.Key[:]) || !bytes.Equal(b.GetAnnouncer(), o.Announcer[:]) || b.GetGroup() != o.Group ||
		!bytes.Equal(b.GetOrderId(), o.OrderID[:]) {
		return ErrPaymentOther
	}
	for i := range o.Invoices {
		v := &o.Invoices[i]
		if bytes.Equal(b.GetPaymentHash(), v.PaymentHash[:]) {
			if b.GetAnnouncement() != v.Announcement || b.GetMsat() != v.Msat {
				return ErrPaymentOther
			}
			return nil
		}
	}
	return ErrPaymentOther
}

// PaymentCounts reports whether a payment receipt is valid and counts for the order; until one does, the order is
// waiting.
func PaymentCounts(r *snp07v1.PaymentReceipt, versions []AnnouncedVersion, o *PaidOrder) error {
	if r == nil {
		return fmt.Errorf("%w: no receipt", ErrPaymentOther)
	}
	if err := VerifyPayment(r, versions); err != nil {
		return err
	}
	return PaymentNames(r, o)
}

// PaymentBodyOf is the body an NSP signs for a payment it booked (Credit without an error): the outcome's seconds,
// its held part (the uncredited part of a credit, or the whole payment) and its excess, the surplus flag and the
// entitlement's paid_until after it, at bookedAt (unix ms). The receipt key, announcer, group, key and order id are
// the caller's.
func PaymentBodyOf(receiptKey, announcer, key [32]byte, group string, p Payment, out CreditOutcome, bookedAt uint64) *snp07v1.PaymentBody {
	received := p.ReceivedMsat
	if received == 0 {
		received = p.Msat
	}
	b := &snp07v1.PaymentBody{ReceiptPubkey: receiptKey[:], Announcer: announcer[:], Group: group, Key: key[:],
		OrderId: p.Order[:], PaymentHash: p.Hash[:], Announcement: p.Version, Msat: p.Msat, ReceivedMsat: received,
		SettledAt: p.SettledAt, Seconds: out.Seconds, Surplus: out.Surplus, BookedAt: bookedAt}
	if h := out.Held; h != nil {
		b.HeldMsat, b.HeldReason = h.Msat, h.Reason
	}
	if x := out.Excess; x != nil {
		b.OverpaidMsat = x.Msat
	}
	if out.Account.Ent != nil {
		b.PaidUntil = out.Account.Ent.PaidUntil
	}
	return b
}
