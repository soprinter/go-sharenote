package snp05

import (
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/nip57/bolt11"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// KindZapReceipt is the NIP-57 zap receipt kind.
const KindZapReceipt = nip57.KindZapReceipt

// ErrReceiptInvalid is an event a reader does not read as a zap receipt (ReadZapReceipt, SNP-05 §Settling, P3F9-1):
// its payment has no receipt, so it is never judged.
var ErrReceiptInvalid = &ReceiptError{Reason: "receipt-invalid"}

// anyFeature accepts every BOLT 9 feature bit: a reader of a receipt reads an invoice already paid, and two readers
// knowing different features must not read one receipt differently.
func anyFeature(int) bool { return true }

// ReadZapReceipt reads a kind:9735 as a reader of payouts does (SNP-05 §Settling, P3F9-1), the full NIP-57 reading
// (Appendix E and F, nmilat's nip57.ValidateZapReceipt): a valid id and signature, as SNP-01 writes them (id and
// pubkey 64, sig 128 lowercase hex: P3F10-3, since sig is outside the id and anyone can re-case it); exactly one p, one bolt11 and one
// description tag; the description an event text SNP-01 reads (evt.Read, the strict event reader: P3F10-3) and a
// validly signed zap request (nmilat's strict reading: an lnurl tag, when present,
// a bech32 lnurl; at most one e and one P; an amount of at most 2^63 − 1) that is also one a Sharenote payee counts
// (ParseZapRequest), written in its canonical serialization byte for byte (CanonicalZapRequest); the bolt11 a BOLT 11
// invoice that reads, its node signature included and any feature bit accepted (nmilat's nip57/bolt11), with
// exactly one payment hash, its description hash the SHA-256 of the description, its amount the request's amount;
// the receipt's p the request's p; and neither the receipt nor the request carrying a nonce tag (NIP-13 is never
// taken on either). Anything else is ErrReceiptInvalid. The receipt's created_at is not bounded here: JudgePayouts
// refuses one above 2^53 − 1 (ErrReceiptCreatedAt) in its place in the verdicts. Which key may sign it, and whose zap
// request it carries, is the ledger's to say (Ledger.ServerKey, Ledger.Issuer). A PaidZap comes from here: one built
// from the event's fields by hand checks none of this.
func ReadZapReceipt(ev *nip01.Event) (PaidZap, error) {
	if ev == nil || ev.Kind != KindZapReceipt || evt.CheckShape(ev) != nil || !evt.IsHex64(ev.ID) || !evt.IsHex64(ev.PubKey) || !evt.IsHex128(ev.Sig) {
		return PaidZap{}, ErrReceiptInvalid
	}
	if len(evt.All(ev, "p")) != 1 || len(evt.All(ev, "bolt11")) != 1 || len(evt.All(ev, "description")) != 1 || len(evt.All(ev, "nonce")) != 0 {
		return PaidZap{}, ErrReceiptInvalid
	}
	if err := nip57.ValidateZapReceipt(ev); err != nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	zr, err := nip57.ParseZapReceipt(ev)
	if err != nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	// The request is read again from the description text by the strict reader, never taken from nmilat's
	// encoding/json decode, so a text another SDK reads differently (or a re-cased sig) never reaches ParseZapRequest.
	read, err := evt.Read([]byte(zr.Description))
	if err != nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	req := &read
	if len(evt.All(req, "nonce")) != 0 {
		return PaidZap{}, ErrReceiptInvalid
	}
	z, err := ParseZapRequest(req)
	if err != nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	if canon, err := CanonicalZapRequest(req); err != nil || string(canon) != zr.Description {
		return PaidZap{}, ErrReceiptInvalid
	}
	inv, err := bolt11.DecodeWith(zr.Bolt11, bolt11.Options{KnownFeature: anyFeature})
	if err != nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	return PaidZap{Zap: z, PaymentHash: inv.PaymentHashHex(), ReceiptID: ev.ID, ReceiptPubkey: ev.PubKey, ReceiptCreatedAt: ev.CreatedAt}, nil
}
