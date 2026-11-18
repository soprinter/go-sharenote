package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp05/snp05test"
)

// zapReceiptCases writes the zap_receipt cases (P3F9-1, P3R9-AUD-02, EXT-03, P3F10): a kind:9735 as a reader of
// payouts reads it (snp05.ReadZapReceipt, SNP-05 §Settling). Each case is {"receipt": <event>} and expects {"paid",
// "error"}: paid the payment in the form of a judge_payouts zaps entry ({id, created_at, signer, p, amount, tags} of
// its zap request, {payment_hash, receipt_id, receipt_pubkey, receipt_created_at} of its receipt) and error null; or
// paid null and error "receipt-invalid". The server's own invoices are real BOLT 11 invoices (nmilat's nip57/bolt11
// writer) signed by node key snp05test.NodeKey; the grammar's cases (P3F10-2) are written word by word
// (snp05test.Raw), their signature never read. The bolt11 cases read the same strings alone (snp05.ReadBolt11).
func zapReceiptCases(f *file) {
	server := uint64(bobSK)
	// P3F10-4: a payout's p is the payee's key; P3F10-5: its e the offer.
	request := func(amount string, extra ...[]string) (nip01.Event, *snp05.ZapRequest) {
		a, _ := new(big.Int).SetString(amount, 10)
		z := &snp05.ZapRequest{Payee: pub(aliceSK), AmountMsat: a, Relays: []string{"wss://relay.example.com"}, CreatedAt: 1700000000,
			Tags: append([][]string{{"payee", pub(aliceSK)}, {"e", offerO}, {"settles", strings.Repeat("0", 63) + "1", amount}}, extra...)}
		zr := z.Event() // signed as is: a request past MaxZapMsat (P3F13-1) is the bolt11 bound's own case below
		must(zr.Sign(sk(issuerSK)))
		return zr, z
	}
	zr, z := request("100")
	ph := sha256.Sum256([]byte("payout 0"))
	base := snp05test.Receipt{Request: zr, ServerKey: server, PaymentHash: ph, CreatedAt: 1700000005}
	paidOf := func(ev nip01.Event, zr nip01.Event, z *snp05.ZapRequest) obj {
		tags := []any{}
		for _, t := range z.Tags {
			tags = append(tags, strs(t))
		}
		return obj{"id": zr.ID, "created_at": zr.CreatedAt, "signer": zr.PubKey, "p": z.Payee, "amount": z.AmountMsat.String(), "tags": tags,
			"payment_hash": hex.EncodeToString(ph[:]), "receipt_id": ev.ID, "receipt_pubkey": ev.PubKey, "receipt_created_at": ev.CreatedAt}
	}
	okOf := func(name string, r snp05test.Receipt, req nip01.Event, rz *snp05.ZapRequest) {
		ev := r.Event()
		f.add("zap receipt: "+name, "zap_receipt", obj{"receipt": ev}, obj{"paid": paidOf(ev, req, rz), "error": nil})
	}
	ok := func(name string, r snp05test.Receipt) { okOf(name, r, zr, z) }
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
	// P3F12-1 (P3R12-ATT-01): a receipt whose created_at is above 2^53 − 1 is not valid (SNP-01 §Reading an event), as
	// every event of every SNP: receipt-invalid, read from its text in every SDK whatever the literal's length.
	ok("created_at 2^53 − 1: read", func() snp05test.Receipt { r := base; r.CreatedAt = 1<<53 - 1; return r }())
	for _, c := range []struct {
		name string
		at   uint64
	}{{"2^53", 1 << 53}, {"2^53 + 1", 1<<53 + 1}, {"10^16", 1e16}, {"2^63", 1 << 63}, {"2^64 − 1", 1<<64 - 1}} {
		bad("created_at "+c.name+": not valid (SNP-01's bound)", edited(func(r *snp05test.Receipt) { r.CreatedAt = c.at }))
	}
	// P3R13-ATT-01 (PAR-L01): created_at literals no uint64 holds, written into the receipt's text (its id and
	// signature are over the original value, so a reader that took the literal would refuse it there too): every SDK
	// reads the case's text with its strict SNP-01 reader, which refuses each one, never a harness abort.
	baseText, err := json.Marshal(base.Event())
	must(err)
	created := []byte(`"created_at":1700000005`)
	if bytes.Count(baseText, created) != 1 {
		panic("zap receipt text: created_at")
	}
	for _, c := range []struct{ name, lit string }{
		{"2^64", "18446744073709551616"}, {"-1", "-1"}, {"1e3", "1e3"}, {"1.0", "1700000005.0"}, {"-0", "-0"},
		{"of 4400 digits", "1" + strings.Repeat("0", longDigits-1)},
	} {
		text := bytes.Replace(baseText, created, []byte(`"created_at":`+c.lit), 1)
		f.add("zap receipt: created_at "+c.name+" in its text: not valid (P3R13-ATT-01)", "zap_receipt", obj{"receipt": json.RawMessage(text)},
			obj{"paid": nil, "error": snp05.ErrReceiptInvalid.Reason})
	}
	// P3R12-ATT-02: the receipt's own P is never read (only the request's): two, upper case, not hex or 1-element.
	ok("two P on the receipt: read (the receipt's own P is not read)", func() snp05test.Receipt {
		r := base
		r.Tags = func(ts [][]string) [][]string {
			return append(ts, []string{"P", pub(carolSK)}, []string{"P", pub(aliceSK)})
		}
		return r
	}())
	ok("a P on the receipt not 64 hex: read", func() snp05test.Receipt {
		r := base
		r.Tags = func(ts [][]string) [][]string { return append(ts, []string{"P", "zz"}) }
		return r
	}())
	// P3R12-PAR-L01: an empty tag [] in the zap request reads and is not echoed in the payment's tags.
	emptyReq, _ := request("100", []string{})
	emptyZ, err := snp05.ParseZapRequest(&emptyReq)
	must(err)
	okOf("an empty tag [] in the zap request: read, not among the payment's tags", snp05test.Receipt{Request: emptyReq, ServerKey: server, PaymentHash: ph, CreatedAt: 1700000005}, emptyReq, emptyZ)

	bad("two bolt11 tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, named(ts, "bolt11")) }))
	bad("two description tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, named(ts, "description")) }))
	bad("two p tags", tagsEdit(func(ts [][]string) [][]string { return append(ts, []string{"p", pub(mallorySK)}) }))
	bad("no bolt11 tag", tagsEdit(func(ts [][]string) [][]string { return without(ts, "bolt11") }))
	bad("no description tag", tagsEdit(func(ts [][]string) [][]string { return without(ts, "description") }))
	// P3F11-3 (P3R11-ATT-03, COR-03, AUD-03): NIP-57's copy rule checked — the receipt's e tags of 2 or more elements are
	// exactly one, the request's one e — so every receipt that counts is one the "#e" filter of SNP-05/08 returns.
	bad("no e on the receipt (the server did not copy it)", tagsEdit(func(ts [][]string) [][]string { return without(ts, "e") }))
	bad("the receipt's e another offer than the request's", tagsEdit(func(ts [][]string) [][]string {
		return append(without(ts, "e"), []string{"e", strings.Repeat("0", 61) + "f01"})
	}))
	bad("two e on the receipt, one the request's", tagsEdit(func(ts [][]string) [][]string {
		return append(ts, []string{"e", strings.Repeat("0", 61) + "f01"})
	}))
	bad("the receipt's e the request's in upper case", tagsEdit(func(ts [][]string) [][]string {
		return append(without(ts, "e"), []string{"e", strings.ToUpper(offerO)})
	}))
	ok("the receipt's e with a relay hint and a one-element e beside it: read (only e tags of 2 or more elements count)",
		func() snp05test.Receipt {
			r := base
			r.Tags = func(ts [][]string) [][]string {
				return append(append(without(ts, "e"), []string{"e", offerO, "wss://relay.example.com"}), []string{"e"})
			}
			return r
		}())
	noE := func() nip01.Event {
		z := *z
		z.Tags = without(z.Tags, "e")
		ev, err := z.Sign(sk(issuerSK))
		must(err)
		return ev
	}()
	bad("a zap request without e, the receipt without e", edited(func(r *snp05test.Receipt) { r.Request = noE }))
	twoE, _ := request("100", []string{"e", strings.Repeat("0", 61) + "f01"})
	bad("a zap request with two e, the receipt copying both", edited(func(r *snp05test.Receipt) { r.Request = twoE }))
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
	// P3F10-2: the invoice's description hash is not read: the receipt carries the request it names, signed by the
	// server whose key the ledger holds.
	okOf("the description another zap request than the one the invoice hashes: read (h is not read), the description's request",
		func() snp05test.Receipt {
			r := base
			r.Description, r.HashOf = string(otherCanon), string(canon)
			return r
		}(), otherEv, &other)
	ok("the invoice's description hash over other bytes: read (h is not read)", func() snp05test.Receipt { r := base; r.HashOf = "x"; return r }())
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
	nonceEv, _ := request("100", []string{"nonce", "1", "0"})
	bad("a nonce tag on the zap request", edited(func(r *snp05test.Receipt) { r.Request = nonceEv }))
	// P3F10-1 (P3R10-ATT-02, COR-01, EXT-01): no Sharenote payer writes an lnurl tag, so a request carrying one is no
	// receipt, whatever its value: no URL is ever parsed.
	lnurlEv, _ := request("100", []string{"lnurl", strings.ToLower(lud01)})
	bad("an lnurl tag on the zap request (a valid LUD-01 lnurl)", edited(func(r *snp05test.Receipt) { r.Request = lnurlEv }))
	lnurlBare, _ := request("100", []string{"lnurl"})
	bad("an lnurl tag without a value on the zap request", edited(func(r *snp05test.Receipt) { r.Request = lnurlBare }))
	forged := base.Event()
	forged.Sig = strings.Repeat("1", 128)
	bad("a forged receipt signature (the server's key named)", forged)
	kind := base.Event()
	kind.Kind = snp05.KindZapRequest
	bad("kind 9734", kind)

	// P3F10-2 (P3R10-ATT-01, MON-01, COR-02, PAR-01): the bolt11 grammar, each boundary. Every invoice is written word
	// by word; its signature (zeros) is never read.
	pf := snp05test.HashField(1, ph)
	dh := sha256.Sum256(canon)
	hf := snp05test.HashField(23, dh)
	at := func(amount string) (nip01.Event, *snp05.ZapRequest) {
		if amount == "100" {
			return zr, z
		}
		return request(amount)
	}
	// rawCase: the receipt carrying bolt11 over a request of amount msat (read: the receipt reads), and the bolt11 read
	// alone (read, or alone: it reads with no amount).
	rawCase := func(name, amount, bolt11 string, read bool, alone ...bool) {
		req, rz := at(amount)
		r := snp05test.Receipt{Request: req, ServerKey: server, PaymentHash: ph, CreatedAt: 1700000005, Bolt11: bolt11}
		if read {
			okOf(name, r, req, rz)
		} else {
			bad(name, r.Event())
		}
		x := obj{"amount_msat": nil, "payment_hash": nil}
		if read {
			x = obj{"amount_msat": amount, "payment_hash": hex.EncodeToString(ph[:])}
		} else if len(alone) > 0 {
			x = obj{"amount_msat": nil, "payment_hash": hex.EncodeToString(ph[:])}
		}
		f.add("bolt11: "+name, "bolt11", obj{"bolt11": bolt11}, x)
	}
	raw := func(hrp string, fields ...snp05test.Field) string { return snp05test.Raw(hrp, fields, nil, false) }
	rawCase("the grammar's invoice: p and h, a zero signature: read", "100", raw("lnbc1n", pf, hf), true)
	rawCase("p alone (no description hash): read", "100", raw("lnbc1n", pf), true)
	ones := make([]byte, 104)
	for i := range ones {
		ones[i] = 31
	}
	rawCase("a signature no key made: read (the signature is not read)", "100", snp05test.Raw("lnbc1n", []snp05test.Field{pf, hf}, ones, false), true)
	rawCase("an x of 2^40 seconds: read (x is not read)", "100", raw("lnbc1n", pf, snp05test.Field{Type: 6, Data: []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}}), true)
	x13 := make([]byte, 13)
	for i := range x13 {
		x13[i] = 31
	}
	rawCase("an x of 13 words: read (x is not read)", "100", raw("lnbc1n", pf, snp05test.Field{Type: 6, Data: x13}), true)
	rawCase("a field of a type no reader knows: read", "100", raw("lnbc1n", snp05test.Field{Type: 31, Data: []byte{1, 2, 3}}, pf), true)
	rawCase("an empty field: read", "100", raw("lnbc1n", pf, snp05test.Field{Type: 13}), true)
	rawCase("100 msat as 1000p: read", "100", raw("lnbc1000p", pf), true)
	// P3F11-1 (SNP-01 §Decimals): an amount has no leading zeros and at most 19 digits, refused by its length before
	// it is converted — 4400 digits fit the 7089-character bound.
	rawCase("100 msat as 001n (leading zeros): not read", "100", raw("lnbc001n", pf), false)
	rawCase("100 msat as 01n (a leading zero): not read", "100", raw("lnbc01n", pf), false)
	rawCase("20 digits (10000000000000000000p): not read", "1000000000000000000", raw("lnbc"+digits(20)+"p", pf), false)
	rawCase("4400 digits: not read", "100", raw("lnbc"+digits(longDigits)+"n", pf), false)
	rawCase("4400 leading zeros then 1n: not read", "100", raw("lnbc"+strings.Repeat("0", longDigits)+"1n", pf), false)
	rawCase("1u: 100000 msat, read", "100000", raw("lnbc1u", pf), true)
	rawCase("1m: 100000000 msat, read", "100000000", raw("lnbc1m", pf), true)
	rawCase("1 (no multiplier): 100000000000 msat, read", "100000000000", raw("lnbc1", pf), true)
	rawCase("the currency bcrt: read", "100", raw("lnbcrt1n", pf), true)
	rawCase("the currency tbs: read", "100", raw("lntbs1n", pf), true)
	rawCase("pico at the bound: 9223372036854775800p, 922337203685477580 msat: read", "922337203685477580", raw("lnbc9223372036854775800p", pf), true)
	rawCase("pico 1 msat past the bound: 9223372036854775810p: not read", "922337203685477581", raw("lnbc9223372036854775810p", pf), false)
	rawCase("pico not ending in 0: 1001p: not read", "100", raw("lnbc1001p", pf), false)
	rawCase("whole units past the bound: 9223373 (9.2e17 msat): not read", "922337300000000000", raw("lnbc9223373", pf), false)
	rawCase("whole units at the bound's floor: 9223372 (922337200000000000 msat): read", "922337200000000000", raw("lnbc9223372", pf), true)
	rawCase("a bech32m checksum: not read", "100", snp05test.Raw("lnbc1n", []snp05test.Field{pf, hf}, nil, true), false)
	rawCase("in upper case: not read", "100", strings.ToUpper(raw("lnbc1n", pf, hf)), false)
	rawCase("a currency with a dash (lnb-c): not read", "100", raw("lnb-c1n", pf), false)
	rawCase("a currency with an underscore (lnbc_): not read", "100", raw("lnbc_1n", pf), false)
	rawCase("no currency (ln1n): not read", "100", raw("ln1n", pf), false)
	rawCase("not ln (lpbc1n): not read", "100", raw("lpbc1n", pf), false)
	rawCase("no amount: the invoice reads without one, the receipt does not", "100", raw("lnbc", pf), false, true)
	rawCase("an unknown multiplier (1x): not read", "100", raw("lnbc1x", pf), false)
	rawCase("no p field: not read", "100", raw("lnbc1n", hf), false)
	rawCase("two p fields: not read", "100", raw("lnbc1n", pf, pf), false)
	rawCase("a second p field of 51 words: not read", "100", raw("lnbc1n", pf, snp05test.Field{Type: 1, Data: pf.Data[:51]}), false)
	rawCase("a p field of 53 words: not read", "100", raw("lnbc1n", snp05test.Field{Type: 1, Data: append(append([]byte{}, pf.Data...), 0)}), false)
	pad := snp05test.Field{Type: 1, Data: append([]byte{}, pf.Data...)}
	pad.Data[51] |= 1
	rawCase("a p field whose last 4 bits are not 0: not read", "100", raw("lnbc1n", pad), false)
	sig := make([]byte, 104)
	tail := func(extra ...byte) string {
		w := append(append(snp05test.Timestamp(), snp05test.FieldWords(pf)...), extra...)
		return snp05test.Encode("lnbc1n", append(w, sig...), false)
	}
	rawCase("a field cut short by the signature: not read", "100", tail(6, 0, 10, 1, 2, 3), false)
	rawCase("one word left before the signature: not read", "100", tail(6), false)
	rawCase("two words left before the signature: not read", "100", tail(6, 0), false)
	rawCase("a data part shorter than timestamp and signature: not read", "100", snp05test.Encode("lnbc1n", make([]byte, 110), false), false)
	// 7089 characters at most: description fields (at most 1023 words each) sized to land exactly on the bound, then
	// one word more.
	sized := func(n int) string {
		left := n - (len("lnbc1n") + 1 + 7 + 55 + 104 + 6) // hrp, 1, timestamp, p field, signature, checksum
		fields := []snp05test.Field{pf}
		for left > 0 {
			k := min(left-3, 1023)
			fields = append(fields, snp05test.Field{Type: 13, Data: make([]byte, k)})
			left -= 3 + k
		}
		return raw("lnbc1n", fields...)
	}
	rawCase("7089 characters: read", "100", sized(snp05.MaxBolt11), true)
	rawCase("7090 characters: not read", "100", sized(snp05.MaxBolt11+1), false)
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

// named returns the first tag of ts named n.
func named(ts [][]string, n string) []string {
	for _, t := range ts {
		if len(t) > 0 && t[0] == n {
			return t
		}
	}
	panic("p3gen: no " + n + " tag")
}

// without returns ts without its tags named n.
func without(ts [][]string, n string) [][]string {
	var out [][]string
	for _, t := range ts {
		if len(t) == 0 || t[0] != n {
			out = append(out, t)
		}
	}
	return out
}
