package snp05

import (
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// KindZapReceipt is the NIP-57 zap receipt kind.
const KindZapReceipt = nip57.KindZapReceipt

// ErrReceiptInvalid is an event a reader does not read as a zap receipt (ReadZapReceipt, SNP-05 §Settling, P3F9-1):
// its payment has no receipt, so it is never judged.
var ErrReceiptInvalid = &ReceiptError{Reason: "receipt-invalid"}

// ReadZapReceipt reads a kind:9735 as a reader of payouts does (SNP-05 §Settling, P3F9-1, P3F10): a valid id and
// signature, as SNP-01 writes them (id and pubkey 64, sig 128 lowercase hex: P3F10-3, since sig is outside the id and
// anyone can re-case it), checked by nmilat's nip57.ValidateZapReceiptForRelay (the NIP-57 Appendix E/F checks, the
// receipt's p the request's p, the invoice's amount the request's); exactly one p, one bolt11 and one description
// tag; the description an event text SNP-01 reads (evt.Read, the strict event reader: P3F10-3) and a validly signed
// zap request that a Sharenote payee counts (ParseZapRequest), written in its canonical serialization byte for byte
// (CanonicalZapRequest), with no lnurl tag (P3F10-1: no Sharenote payer writes one, so no URL is ever parsed); the
// bolt11 read by SNP-05's grammar (ReadBolt11, P3F10-2: its amount, the request's amount, and its one payment hash —
// never its signature, description hash, expiry or any other field); and neither the receipt nor the request carrying
// a nonce tag (NIP-13 is never taken on either). Anything else is ErrReceiptInvalid. The receipt's created_at is not
// bounded here: JudgePayouts refuses one above 2^53 − 1 (ErrReceiptCreatedAt) in its place in the verdicts. Which key
// may sign it, and whose zap request it carries, is the ledger's to say (Ledger.ServerKey, Ledger.Issuer). The cheap
// checks come first, the signatures last. A PaidZap comes from here: one built from the event's fields by hand checks
// none of this.
func ReadZapReceipt(ev *nip01.Event) (PaidZap, error) {
	if ev == nil || ev.Kind != KindZapReceipt || evt.CheckShape(ev) != nil || !evt.IsHex64(ev.ID) || !evt.IsHex64(ev.PubKey) || !evt.IsHex128(ev.Sig) {
		return PaidZap{}, ErrReceiptInvalid
	}
	bs := evt.All(ev, "bolt11")
	if len(evt.All(ev, "p")) != 1 || len(bs) != 1 || len(bs[0]) < 2 || len(evt.All(ev, "description")) != 1 || len(evt.All(ev, "nonce")) != 0 {
		return PaidZap{}, ErrReceiptInvalid
	}
	inv, ok := ReadBolt11(bs[0][1])
	if !ok || inv.AmountMsat == nil {
		return PaidZap{}, ErrReceiptInvalid
	}
	// The relay reading leaves the invoice's description hash and the lnurl tag to the caller: SNP-05 reads neither.
	if err := nip57.ValidateZapReceiptForRelay(ev); err != nil {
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
	if len(evt.All(req, "nonce")) != 0 || len(evt.All(req, "lnurl")) != 0 {
		return PaidZap{}, ErrReceiptInvalid
	}
	z, err := ParseZapRequest(req)
	if err != nil || inv.AmountMsat.Cmp(z.AmountMsat) != 0 {
		return PaidZap{}, ErrReceiptInvalid
	}
	if canon, err := CanonicalZapRequest(req); err != nil || string(canon) != zr.Description {
		return PaidZap{}, ErrReceiptInvalid
	}
	return PaidZap{Zap: z, PaymentHash: inv.PaymentHash, ReceiptID: ev.ID, ReceiptPubkey: ev.PubKey, ReceiptCreatedAt: ev.CreatedAt}, nil
}
