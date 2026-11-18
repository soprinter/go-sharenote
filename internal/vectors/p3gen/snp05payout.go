package main

import (
	"encoding/hex"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

// payoutRequestCases writes the payout's own payer checks (SNP-05 §Zaps, Paying, and §Settling):
//   - check_invoice with "payout": true (P3F11-4, P3R11-UX-01): snp05.CheckPayoutInvoice — the request read as a payee
//     counts it, then one a reader reads the receipt of (no lnurl, no nonce, exactly one e of 64 lowercase hex, at
//     most one P of 64 hex: else payout-unreadable, held), then every check_invoice check; without "payout" the same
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
	} {
		in := obj{"payee": pub(bobSK), "pay": nil}
		if c.pay != nil {
			in["pay"] = *c.pay
		}
		f.add("payout destination: "+c.name, "payout_destination", in, obj{"destination": c.to})
	}
}

func ptr[T any](v T) *T { return &v }
