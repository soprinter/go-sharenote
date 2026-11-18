package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp05/snp05test"
)

// zapReceiptCases writes the zap_receipt cases (P3F9-1, P3R9-AUD-02, EXT-03): a kind:9735 as a reader of payouts reads
// it (snp05.ReadZapReceipt, SNP-05 §Settling). Each case is {"receipt": <event>} and expects {"paid", "error"}: paid
// the payment in the form of a judge_payouts zaps entry ({id, created_at, signer, p, amount, tags} of its zap request,
// {payment_hash, receipt_id, receipt_pubkey, receipt_created_at} of its receipt) and error null; or paid null and
// error "receipt-invalid". Every invoice is a real BOLT 11 invoice (nmilat's nip57/bolt11 writer) signed by node key
// snp05test.NodeKey, its timestamp snp05test.InvoiceTime.
func zapReceiptCases(f *file) {
	server := uint64(bobSK)
	z := &snp05.ZapRequest{Payee: pub(server), AmountMsat: big.NewInt(100), Relays: []string{"wss://relay.example.com"}, CreatedAt: 1700000000,
		Tags: [][]string{{"payee", pub(aliceSK)}, {"settles", strings.Repeat("0", 63) + "1", "100"}}}
	zr, err := z.Sign(sk(issuerSK))
	must(err)
	ph := sha256.Sum256([]byte("payout 0"))
	base := snp05test.Receipt{Request: zr, ServerKey: server, PaymentHash: ph, CreatedAt: 1700000005}
	paid := func(ev nip01.Event) obj {
		tags := []any{}
		for _, t := range z.Tags {
			tags = append(tags, strs(t))
		}
		return obj{"id": zr.ID, "created_at": zr.CreatedAt, "signer": zr.PubKey, "p": pub(server), "amount": "100", "tags": tags,
			"payment_hash": hex.EncodeToString(ph[:]), "receipt_id": ev.ID, "receipt_pubkey": ev.PubKey, "receipt_created_at": ev.CreatedAt}
	}
	ok := func(name string, r snp05test.Receipt) {
		ev := r.Event()
		f.add("zap receipt: "+name, "zap_receipt", obj{"receipt": ev}, obj{"paid": paid(ev), "error": nil})
	}
	bad := func(name string, ev nip01.Event) {
		f.add("zap receipt: "+name, "zap_receipt", obj{"receipt": ev}, obj{"paid": nil, "error": snp05.ErrReceiptInvalid.Reason})
	}
	edited := func(e func(r *snp05test.Receipt)) nip01.Event {
		r := base
		e(&r)
		return r.Event()
	}
	tagsEdit := func(f func([][]string) [][]string) nip01.Event {
		return edited(func(r *snp05test.Receipt) { r.Tags = f })
	}

	ok("the server's receipt: read, every field from the event", base)
	ok("an invoice with feature bits no reader may know: read", func() snp05test.Receipt { r := base; r.Features = []uint16{14, 100}; return r }())
	ok("created_at 2^53: read (JudgePayouts places it, created-at-range)", func() snp05test.Receipt { r := base; r.CreatedAt = 1 << 53; return r }())

	bad("two bolt11 tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, ts[1]) }))
	bad("two description tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, ts[2]) }))
	bad("two p tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, []string{"p", pub(mallorySK)}) }))
	bad("no bolt11 tag", tagsEdit(func(ts [][]string) [][]string { return [][]string{ts[0], ts[2]} }))
	bad("no description tag", tagsEdit(func(ts [][]string) [][]string { return ts[:2] }))
	bad("the receipt's p not the request's", tagsEdit(func(ts [][]string) [][]string { return append([][]string{{"p", pub(mallorySK)}}, ts[1:]...) }))
	bad("a nonce tag on the receipt", tagsEdit(func(ts [][]string) [][]string { return append(ts, []string{"nonce", "1", "0"}) }))
	pretty, _ := json.Marshal(map[string]any{"pubkey": zr.PubKey, "id": zr.ID, "created_at": zr.CreatedAt, "kind": zr.Kind, "tags": zr.Tags, "content": zr.Content, "sig": zr.Sig})
	bad("the description the request in another key order (not its canonical serialization)",
		edited(func(r *snp05test.Receipt) { r.Description, r.HashOf = string(pretty), string(pretty) }))
	canon, _ := snp05.CanonicalZapRequest(&zr)
	other := *z
	other.CreatedAt++
	otherEv, err := other.Sign(sk(issuerSK))
	must(err)
	otherCanon, _ := snp05.CanonicalZapRequest(&otherEv)
	bad("the description another zap request than the one the invoice hashes",
		edited(func(r *snp05test.Receipt) { r.Description, r.HashOf = string(otherCanon), string(canon) }))
	bad("the invoice's description hash over other bytes", edited(func(r *snp05test.Receipt) { r.HashOf = "x" }))
	forgedReq := zr
	forgedReq.Sig = strings.Repeat("0", 128)
	forgedCanon, _ := snp05.CanonicalZapRequest(&forgedReq)
	bad("the description a zap request with a forged signature", edited(func(r *snp05test.Receipt) { r.Description = string(forgedCanon) }))
	bad("the invoice 1 msat short of the request's amount", edited(func(r *snp05test.Receipt) { r.AmountMsat = 99 }))
	bad("a bolt11 that does not decode", edited(func(r *snp05test.Receipt) { r.Bolt11 = "lnbc1notaninvoice" }))
	inv := base.Invoice()
	const cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	flipped := inv[:len(inv)-1] + string(cs[(strings.IndexByte(cs, inv[len(inv)-1])+1)%32])
	bad("a bolt11 one checksum character off", edited(func(r *snp05test.Receipt) { r.Bolt11 = flipped }))
	nonce := *z
	nonce.Tags = append(slices.Clone(z.Tags), []string{"nonce", "1", "0"})
	nonceEv, err := nonce.Sign(sk(issuerSK))
	must(err)
	bad("a nonce tag on the zap request", edited(func(r *snp05test.Receipt) { r.Request = nonceEv }))
	forged := base.Event()
	forged.Sig = strings.Repeat("1", 128)
	bad("a forged receipt signature (the server's key named)", forged)
	kind := base.Event()
	kind.Kind = snp05.KindZapRequest
	bad("kind 9734", kind)
	// P3F10-3: sig is 128 lowercase hex at every entry point. sig is outside the id, so anyone (a relay) can re-case a
	// genuine receipt, or a genuine request inside a description the invoice then hashes; both stay valid BIP-340.
	upper := base.Event()
	upper.Sig = strings.ToUpper(upper.Sig)
	bad("the server's receipt with its sig in upper case (P3F10-3)", upper)
	upperReq := zr
	upperReq.Sig = strings.ToUpper(zr.Sig)
	upperCanon, _ := snp05.CanonicalZapRequest(&upperReq)
	bad("the zap request inside the description with its sig in upper case (P3F10-3)", edited(func(r *snp05test.Receipt) { r.Description = string(upperCanon) }))
}
