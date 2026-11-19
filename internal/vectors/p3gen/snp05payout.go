package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

// payoutRequestCases writes the payout's own payer checks (SNP-05 §Zaps, Paying, and §Settling):
//   - check_invoice with "payout": true (P3F11-4, P3R11-UX-01): snp05.CheckPayoutInvoice — the request read as a payee
//     counts it, then one every reader counts (no lnurl, no nonce, at most one P of 64 hex, and the zap level as far
//     as it needs no ledger, P3F12-3: one payee, its settles or period tags in form, one e — else payout-unreadable,
//     held), then every check_invoice check; without "payout" the same
//     request is an order or access payment, which the rule never touches;
//   - payout_destination (P3F11-5, P3R11-AUD-02): {payee, pay} → {destination}: the first lightning destination of
//     the payee's lightning Pay announcement and only it (null: held).
func payoutRequestCases(f *file, srv func(lo, hi string, allows bool) obj, inv func(amount any, hash, network string) obj) {
	settles := []string{"settles", strings.Repeat("0", 63) + "1", "21000"}
	payout := func(extra ...[]string) nip01.Event {
		return zapReq(append([][]string{{"payee", pub(bobSK)}, {"e", offerO}, settles}, extra...), "", "21000")
	}
	without := func(ev nip01.Event, name string) nip01.Event {
		e := ev
		e.Tags = nil
		for _, t := range ev.Tags {
			if t[0] != name {
				e.Tags = append(e.Tags, t)
			}
		}
		return sign(e, aliceSK)
	}
	other := strings.Repeat("0", 61) + "f01"
	lnPay := func(v string) nip01.Event {
		return zapReq([][]string{{"payee", v}, {"e", offerO}, {"period", offerO, "0", "3600", "21000"}}, "", "21000")
	}
	forged := payout()
	forged.Sig = strings.Repeat("0", 128)
	for _, c := range []struct {
		name   string
		zr     nip01.Event
		payout bool
		pay    bool
		reason any
	}{
		{"a payout: every check holds", payout(), true, true, nil},
		{"a payout with one P (64 hex): pay", payout([]string{"P", pub(carolSK)}), true, true, nil},
		{"a payout with one P in upper case: pay (a reader reads it)", payout([]string{"P", strings.ToUpper(pub(carolSK))}), true, true, nil},
		{"a payout with an lnurl tag (a valid LUD-01 lnurl): payout-unreadable", payout([]string{"lnurl", strings.ToLower(lud01)}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with an lnurl tag without a value: payout-unreadable", payout([]string{"lnurl"}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with a nonce tag: payout-unreadable", payout([]string{"nonce", "1", "0"}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout without e: payout-unreadable", without(payout(), "e"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with two e: payout-unreadable", payout([]string{"e", other}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout whose e is in upper case: payout-unreadable", zapReq([][]string{{"payee", pub(bobSK)}, {"e", strings.ToUpper(offerO)}, settles}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with a one-element e beside its e: payout-unreadable", payout([]string{"e"}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with two P: payout-unreadable", payout([]string{"P", pub(carolSK)}, []string{"P", pub(aliceSK)}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with a P not 64 hex: payout-unreadable", payout([]string{"P", "zz"}), true, false, snp05.ErrPayoutUnreadable.Reason},
		// P3F12-3 (P3R12-PAR-01): the zap level a reader judges, as far as it needs no ledger — exactly one payee of 64
		// lowercase hex (or ln:<address>), settles tags in form adding up to the amount, each single tag positive,
		// one e — else every reader settles nothing, and the payer would pay those periods again.
		{"a payout whose payee is in upper case: payout-unreadable", zapReq([][]string{{"payee", strings.ToUpper(pub(bobSK))}, {"e", offerO}, settles}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout without payee: payout-unreadable", without(payout(), "payee"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with two payee: payout-unreadable", payout([]string{"payee", pub(bobSK)}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout whose payee is not a key: payout-unreadable", zapReq([][]string{{"payee", "bob"}, {"e", offerO}, settles}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout without settles: payout-unreadable", without(payout(), "settles"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout whose settles msat is 021000 (a leading zero): payout-unreadable", zapReq([][]string{{"payee", pub(bobSK)}, {"e", offerO}, {"settles", settles[1], "021000"}}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout whose settles msat has 21 digits: payout-unreadable", zapReq([][]string{{"payee", pub(bobSK)}, {"e", offerO}, {"settles", settles[1], "1" + strings.Repeat("0", 20)}}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout whose settles do not add up to its amount: payout-unreadable", zapReq([][]string{{"payee", pub(bobSK)}, {"e", offerO}, {"settles", settles[1], "20999"}}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with a single settles of 0 msat: payout-unreadable", payout([]string{"settles", strings.Repeat("0", 63) + "2", "0"}), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout of one period: pay", zapReq([][]string{{"payee", "ln:bob@b.example"}, {"e", offerO}, {"period", offerO, "0", "3600", "21000"}}, "", "21000"), true, true, nil},
		// N2SF-36 (SNPS-0067): an ln: payee is SNP-04 row 3's ASCII address — never a runtime's Unicode lowering.
		{"an ln: guest payout to ln:<U+A7CB>@b.example (a capital since Unicode 16): payout-unreadable", lnPay("ln:\uA7CB@b.example"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:<U+212A>im@b.example (the Kelvin sign): payout-unreadable", lnPay("ln:\u212Aim@b.example"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:<U+00C9>@b.example: payout-unreadable", lnPay("ln:\u00c9@b.example"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:Bob@b.example: payout-unreadable", lnPay("ln:Bob@b.example"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:bob (no @): payout-unreadable", lnPay("ln:bob"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:b ob@b.example: payout-unreadable", lnPay("ln:b ob@b.example"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout to ln:bob+x_y.z-w@b-c.example: pay", lnPay("ln:bob+x_y.z-w@b-c.example"), true, true, nil},
		{"an ln: guest payout with a settles tag: payout-unreadable", zapReq([][]string{{"payee", "ln:bob@b.example"}, {"e", offerO}, {"period", offerO, "0", "3600", "21000"}, settles}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"an ln: guest payout whose e is another offer than its periods': payout-unreadable", zapReq([][]string{{"payee", "ln:bob@b.example"}, {"e", other}, {"period", offerO, "0", "3600", "21000"}}, "", "21000"), true, false, snp05.ErrPayoutUnreadable.Reason},
		{"a payout with a forged signature: the request's reason first", forged, true, false, snp05.ErrZapRequest.Reason},
		{"an order or access payment with an lnurl tag: pay (the payout rule is not ParseZapRequest's)", payout([]string{"lnurl", strings.ToLower(lud01)}), false, true, nil},
		{"an order or access payment without e: pay", zapReq(nil, "", "21000"), false, true, nil},
	} {
		h, err := snp05.DescriptionHash(&c.zr)
		must(err)
		in := obj{"zap_request": c.zr, "server": srv("1000", "1000000000", true), "invoice": inv("21000", hex.EncodeToString(h[:]), "lnbc"),
			"network": "lnbc", "tried": []any{}}
		if c.payout {
			in["payout"] = true
		}
		f.add("invoice: "+c.name, "check_invoice", in, obj{"pay": c.pay, "error": c.reason})
	}
	// P3F13-1 (P3R13-MON-01): a payout of one msat past MaxZapMsat has a receipt no reader reads: ParseZapRequest
	// refuses it, so the payer never pays it, even at a server and an invoice that would take it; MaxZapMsat itself
	// pays.
	for _, c := range []struct {
		amount string
		pay    bool
		reason any
	}{{"922337203685477580", true, nil}, {"922337203685477581", false, snp05.ErrZapAmount.Reason}} {
		zr := zapReq([][]string{{"payee", pub(bobSK)}, {"e", offerO}, {"settles", settles[1], c.amount}}, "", c.amount)
		h, err := snp05.DescriptionHash(&zr)
		must(err)
		f.add("invoice: a payout of "+c.amount+" msat (P3F13-1: at most MaxZapMsat)", "check_invoice",
			obj{"zap_request": zr, "server": srv("1000", "9223372036854775807", true), "invoice": inv(c.amount, hex.EncodeToString(h[:]), "lnbc"),
				"network": "lnbc", "tried": []any{}, "payout": true},
			obj{"pay": c.pay, "error": c.reason})
	}
	// payout-unreadable comes before the server and invoice checks.
	lnurl := payout([]string{"lnurl", strings.ToLower(lud01)})
	f.add("invoice: a payout with an lnurl tag at a server without Nostr: payout-unreadable first", "check_invoice",
		obj{"zap_request": lnurl, "server": srv("1000", "1000000000", false), "invoice": inv("21000", strings.Repeat("00", 32), "lnbc"),
			"network": "lnbc", "tried": []any{}, "payout": true},
		obj{"pay": false, "error": snp05.ErrPayoutUnreadable.Reason})

	payAnn := func(signer uint64, tags ...[]string) nip01.Event {
		return sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: 1700000000, Tags: append([][]string{{"d", "lightning"}}, tags...)}, signer)
	}
	for _, c := range []struct {
		name string
		pay  *nip01.Event
		to   any
	}{
		{"the first lightning destination, after an onchain one", ptr(payAnn(bobSK, []string{"pay", "onchain", "x"}, []string{"pay", "lightning", "first@b.example"},
			[]string{"pay", "lightning", "second@b.example"})), "first@b.example"},
		{"one lightning destination", ptr(payAnn(bobSK, []string{"pay", "lightning", "bob@b.example"})), "bob@b.example"},
		{"no lightning destination: held", ptr(payAnn(bobSK, []string{"pay", "onchain", "x"})), nil},
		{"an announcement another key signed: held", ptr(payAnn(mallorySK, []string{"pay", "lightning", "evil@attacker.example"})), nil},
		{"no announcement: held", nil, nil},
		// P3R12-MON-01: an announcement that is not a valid SNP-03 Pay has no destination, even when a later tag would
		// be one: the payout is held, never paid at the second tag.
		{"a first lightning tag without its address (not a valid Pay): held", ptr(payAnn(bobSK, []string{"pay", "lightning"}, []string{"pay", "lightning", "b@y.example"})), nil},
		{"a first lightning destination that is no Lightning address (not a valid Pay): held", ptr(payAnn(bobSK, []string{"pay", "lightning", "lno1qcp4256ypq"},
			[]string{"pay", "lightning", "b@y.example"})), nil},
		// P3R13-MON-02: every rule of SNP-03 §Pay decides validity, not only the pay tags
		// N2SF-1: a Pay has no min; a min tag of any shape is no rule: the payout is paid at its destination.
		{"a min tag in usd with a leading zero (no rule, N2SF-1): paid at its destination", ptr(payAnn(bobSK, []string{"pay", "lightning", "bob@b.example"}, []string{"min", "05", "usd"})), "bob@b.example"},
		{"9 relay tags (not a valid Pay): held", ptr(payAnn(bobSK, append([][]string{{"pay", "lightning", "bob@b.example"}}, relayTags(9)...)...)), nil},
		{"8 relay tags", ptr(payAnn(bobSK, append([][]string{{"pay", "lightning", "bob@b.example"}}, relayTags(8)...)...)), "bob@b.example"},
		{"two expiration tags (not a valid Pay): held", ptr(payAnn(bobSK, []string{"pay", "lightning", "bob@b.example"}, []string{"expiration", "1800000000"}, []string{"expiration", "1800000001"})), nil},
		// P3F13-3: a chain's announcement (d its genesis id) is not a valid Pay: held, even with a lightning destination
		{"a d of a chain's genesis id (not a valid Pay): held", ptr(sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: 1700000000,
			Tags: [][]string{{"d", strings.Repeat("ab", 32)}, {"pay", "lightning", "bob@b.example"}}}, bobSK)), nil},
	} {
		in := obj{"payee": pub(bobSK), "pay": nil}
		if c.pay != nil {
			in["pay"] = *c.pay
		}
		f.add("payout destination: "+c.name, "payout_destination", in, obj{"destination": c.to})
	}
}

func ptr[T any](v T) *T { return &v }

// relayTags returns n distinct relay tags.
func relayTags(n int) [][]string {
	out := make([][]string, n)
	for i := range out {
		out[i] = []string{"relay", fmt.Sprintf("wss://r%d.example", i)}
	}
	return out
}
