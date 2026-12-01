package snp07test

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	top  = U64(^uint64(0)) // 2^64 − 1
	t0   = 1_800_000_000
	day  = 86400
	cap1 = 31 * day
	p1   = 50_000 // V1's price per hour, msat
	v0   = "0000000000000000000000000000000000000000000000000000000000000000"
	v3   = "3333333333333333333333333333333333333333333333333333333333333333"
)

func genAccess(b *builder) {
	genOrderFit(b)
	genCredits(b)
	genAdjust(b)
	genTransferRequest(b)
	genDigest(b)
	genZap(b)
	genRefusals(b)
}

func genOrderFit(b *builder) {
	add := func(name string, o OrderJSON, w map[string]any) {
		b.add("order_fit", name, o, strs(w).(map[string]any))
	}
	base := OrderJSON{Now: t0, CapSeconds: cap1, PriceMsat: p1, MinHours: 24, Msat: 24 * p1}
	at := func(paid U64) OrderJSON { o := base; o.PaidUntil = t0 + paid; return o }
	edge := U64(cap1 - 60 - 24*3600)
	add("paid + asked = cap − 60 s: pay", at(edge), map[string]any{"kind": "pay"})
	add("paid + asked = cap − 60 s − 1 s: pay", at(edge-1), map[string]any{"kind": "pay"})
	add("paid + asked = cap − 60 s + 1 s: refused; less than min_hours fits, renew from 1 s later",
		at(edge+1), map[string]any{"kind": "renew-from", "hours": 23, "renew_from": t0 + 1})
	past := base
	past.PaidUntil, past.Msat = t0-10*day, 41*24*p1
	add("paid_until 10 d in the past, cap 31 d, asking 41 d: refused, 743 h offered", past, map[string]any{"kind": "offer", "paid": 0, "hours": 743})
	m743 := OrderJSON{CapSeconds: cap1, PriceMsat: p1, MinHours: 743, Msat: 743 * p1, PaidUntil: t0}
	fits := m743
	fits.Now = t0 - 3540
	add("cap 31 d, min_hours 743 h: fits from paid_until − 59 min", fits, map[string]any{"kind": "pay"})
	early := m743
	early.Now = t0 - 3541
	add("cap 31 d, min_hours 743 h: one second earlier it does not; renew from paid_until − 59 min", early,
		map[string]any{"kind": "renew-from", "hours": 742, "renew_from": t0 - 3540})
	never := base
	never.MinHours, never.Msat = 744, 744*p1
	add("cap 31 d, min_hours 744 h: cannot be bought", never, map[string]any{"kind": "cannot-be-bought"})
	unknown := base
	unknown.CapSeconds = 0
	add("credit_cap_seconds 0: do not pay", unknown, map[string]any{"kind": "cap-unknown"})
	exp := at(day)
	exp.Expected = t0 + 30*day
	add("the expected paid_until counts when larger than the entitlement's", exp, map[string]any{"kind": "renew-from", "paid": 30 * day})
	sub := base
	sub.Msat = 1
	add("a payment below one hour (pro rata) on an empty entitlement: pay", sub, map[string]any{"kind": "pay"})

	// 2^64 − 1 boundaries: nothing wraps.
	far := base
	far.PaidUntil = top
	add("paid_until 2^64 − 1: refused, renew from 2^64 − 1 − (cap − 60 s − min_hours), no wrap", far,
		map[string]any{"kind": "renew-from", "renew_from": top - (cap1 - 60 - 24*3600)})
	late := base
	late.Now = top
	add("now 2^64 − 1, nothing paid: pay", late, map[string]any{"kind": "pay", "paid": 0})
	huge := base
	huge.Msat = top
	add("2^64 − 1 msat asked: refused, whole hours offered", huge, map[string]any{"kind": "offer", "hours": 743})
	for _, c := range []struct {
		name string
		cap  U64
	}{{"credit_cap_seconds 2^64 − 1: unknown", top}, {"credit_cap_seconds 400 d + 1 s: unknown", 400*day + 1},
		{"credit_cap_seconds 31 d − 1 s: unknown", cap1 - 1}} {
		o := base
		o.CapSeconds = c.cap
		add(c.name, o, map[string]any{"kind": "cap-unknown"})
	}
	edgeCap := base
	edgeCap.CapSeconds = 400 * day
	add("credit_cap_seconds 400 d: known", edgeCap, map[string]any{"kind": "pay"})

	// A pending next (P3R1-UX-07): paying at any other version would be held next-pending.
	pend := at(day)
	pend.Version, pend.Next, pend.NextFrom = Version2, v3, t0+3600
	add("a next at another version pending until next.from: next-pending, renewal from next.from", pend,
		map[string]any{"kind": "next-pending", "renew_from": t0 + 3600})
	same := pend
	same.Version = v3
	add("paying at the pending next's own version: pay", same, map[string]any{"kind": "pay"})
	passed := pend
	passed.NextFrom = t0
	add("the next's from reached (it folds): the order is judged as any other", passed, map[string]any{"kind": "pay"})
	pendUnknown := pend
	pendUnknown.CapSeconds = 0
	add("a pending next and an unknown cap: cap-unknown first", pendUnknown, map[string]any{"kind": "cap-unknown"})
}

func ver(id string, created, eff, price U64) VersionJSON {
	return VersionJSON{ID: id, CreatedAt: created, EffectiveAt: eff, Hourly: true, PriceMsat: price, MinHours: 24}
}

func pay(msat, settled U64, v string, now U64) CreditStep {
	h := fmt.Sprintf("%064x", msat^settled)
	// every access payment has an order (SPEC1-15): one per payment here, never all zero
	return CreditStep{Payment: PaymentJSON{Hash: h, Msat: msat, ReceivedMsat: msat, SettledAt: settled, Version: v, Order: "0f" + h[34:]}, Now: now, Cap: cap1}
}

func ent(v string, pu U64, next *CreditNextJSON) *EntJSON {
	return &EntJSON{Announcement: v, PaidUntil: pu, Next: next}
}

func held(reason string, extra map[string]any) map[string]any {
	m := map[string]any{"reason": reason}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func genCredits(b *builder) {
	add := func(name string, in CreditsInput, w ...map[string]any) {
		for i := range w {
			w[i] = strs(w[i]).(map[string]any)
		}
		b.addSeq("credits", name, in, w)
	}
	raise := []VersionJSON{ver(Version1, t0-1000, t0-1000, p1), ver(Version2, t0, t0, 60_000)}
	hist := []ZapJSON{{SettledAt: t0 - 5000, Seconds: day}}
	running := AccountJSON{Ent: ent(Version1, t0+3600, nil), CreditSeq: 3, Zaps: hist}

	add("seconds and carry over two payments", CreditsInput{Versions: raise[:1], Steps: []CreditStep{
		pay(50_001, t0, Version1, t0), pay(49_999, t0+10, Version1, t0+10)}},
		map[string]any{"credited": true, "seconds": 3600, "held": nil},
		map[string]any{"credited": true, "seconds": 3600})
	add("a new entitlement starts at the time of crediting", CreditsInput{Versions: raise[:1], Steps: []CreditStep{pay(24*p1, t0-600, Version1, t0)}},
		map[string]any{"credited": true, "seconds": 24 * 3600})
	add("the cap binds: the excess held over-cap, listed", CreditsInput{Versions: raise[:1],
		Account: AccountJSON{Ent: ent(Version1, t0+30*day, nil), CreditSeq: 1},
		Steps:   []CreditStep{pay(48*p1, t0, Version1, t0)}},
		map[string]any{"credited": true, "seconds": day, "uncredited_msat": 24 * p1,
			"held": held("over-cap", map[string]any{"msat": 24 * p1, "cap_seconds": cap1, "listed": true, "whole": false})})
	add("the cap reached at 2^64 − 1 msat with a carry of 2^64 − 2: held whole at its own msat, no overflow", CreditsInput{
		Versions: []VersionJSON{ver(Version1, 1, 1, top)},
		Account:  AccountJSON{Ent: ent(Version1, t0+cap1, nil), CreditSeq: 1, Carry: top - 1},
		Steps:    []CreditStep{pay(top, t0, Version1, t0)}},
		map[string]any{"credited": false, "error": nil, "held": held("over-cap", map[string]any{"msat": top, "whole": true}),
			"account": map[string]any{"carry": top - 1}})
	add("the cap reached: the payment held whole at its own msat, the carry unchanged (P3R1-MON-05)", CreditsInput{Versions: raise[:1],
		Account: AccountJSON{Ent: ent(Version1, t0+cap1, nil), CreditSeq: 1, Carry: 3599 * p1},
		Steps:   []CreditStep{pay(p1, t0, Version1, t0)}},
		map[string]any{"credited": false, "seconds": 0, "uncredited_msat": 0,
			"held":    held("over-cap", map[string]any{"msat": p1, "cap_seconds": cap1, "listed": true, "whole": true}),
			"account": map[string]any{"carry": 3599 * p1, "credit_seq": 1}})
	add("below price / 3600 msat: credited 0 s into carry, not held", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{pay(13, t0, Version1, t0)}},
		map[string]any{"credited": true, "seconds": 0, "held": nil, "account": map[string]any{"carry": 13 * 3600}})
	add("the version at e: effective + 19 min 59 s ⇒ credited at e (in the grace)", CreditsInput{Versions: raise, Account: running,
		Steps: []CreditStep{pay(p1, t0+1199, Version1, t0+1199)}}, map[string]any{"credited": true, "seconds": 3600, "held": nil})
	add("the version at e: effective + 20 min 00 s ⇒ still credited at e", CreditsInput{Versions: raise, Account: running,
		Steps: []CreditStep{pay(p1, t0+1200, Version1, t0+1200)}}, map[string]any{"credited": true, "seconds": 3600})
	add("the version at e: effective + 20 min 01 s ⇒ held, superseded by the newer version", CreditsInput{Versions: raise, Account: running,
		Steps: []CreditStep{pay(p1, t0+1201, Version1, t0+1201)}},
		map[string]any{"credited": false, "held": held("version-superseded", map[string]any{"superseded_by": Version2, "whole": true, "listed": true})})
	add("judged at settled_at, not at the time of crediting", CreditsInput{Versions: raise, Account: running,
		Steps: []CreditStep{pay(p1, t0+600, Version1, t0+86400)}}, map[string]any{"credited": true})
	add("the grace budget shared by two payments: the second gets what the first left", CreditsInput{Versions: raise,
		Account: AccountJSON{Ent: ent(Version1, t0+3600, nil), CreditSeq: 3, Zaps: []ZapJSON{{SettledAt: t0 - 5000, Seconds: 43200}}},
		Steps:   []CreditStep{pay(18*p1, t0+60, Version1, t0+60), pay(18*p1, t0+120, Version1, t0+120)}},
		map[string]any{"credited": true, "seconds": 64800, "held": nil},
		map[string]any{"credited": true, "seconds": 21600, "uncredited_msat": 12 * p1,
			"held": held("version-superseded", map[string]any{"msat": 12 * p1, "superseded_by": Version2, "whole": false})})
	add("the grace budget: the last zap credit before the raise when larger than min_hours", CreditsInput{Versions: raise,
		Account: AccountJSON{Ent: ent(Version1, t0+3600, nil), CreditSeq: 3, Zaps: []ZapJSON{{SettledAt: t0 - 5000, Seconds: 2 * day}}},
		Steps:   []CreditStep{pay(48*p1, t0+60, Version1, t0+60)}}, map[string]any{"credited": true, "seconds": 2 * day, "held": nil})
	add("a newer version auto-acceptable from e does not supersede it", CreditsInput{Versions: raise, Auto: [][2]string{{Version1, Version2}},
		Account: running, Steps: []CreditStep{pay(p1, t0+5000, Version1, t0+5000)}}, map[string]any{"credited": true, "seconds": 3600, "held": nil})
	add("a lower-priced newer version not auto-acceptable still supersedes", CreditsInput{
		Versions: []VersionJSON{ver(Version1, t0-1000, t0-1000, p1), ver(Version2, t0, t0, 40_000)}, Account: running,
		Steps: []CreditStep{pay(p1, t0+1201, Version1, t0+1201)}}, map[string]any{"credited": false, "held": held("version-superseded", nil)})
	quick := []VersionJSON{ver(Version1, t0-1000, t0-1000, p1), ver(Version2, t0, t0, 60_000), ver(v3, t0+600, t0+600, 70_000)}
	add("two quick raises: judged from the first one's effective time", CreditsInput{Versions: quick, Account: running,
		Steps: []CreditStep{pay(p1, t0+1100, Version1, t0+1100), pay(p1, t0+1201, Version1, t0+1201)}},
		map[string]any{"credited": true},
		map[string]any{"credited": false, "held": held("version-superseded", map[string]any{"superseded_by": Version2})})
	newer := []VersionJSON{ver(Version1, t0-200_000, t0-200_000, p1), ver(Version2, t0-100_000, t0-100_000, 60_000)}
	add("a renewal at a newer version while paid time runs: next from the old paid_until", CreditsInput{Versions: newer,
		Account: AccountJSON{Ent: ent(Version1, t0+3600, nil), CreditSeq: 2},
		Steps:   []CreditStep{pay(60_000, t0, Version2, t0)}},
		map[string]any{"credited": true, "seconds": 3600, "account": map[string]any{"entitlement": map[string]any{
			"announcement": Version1, "paid_until": t0 + 7200, "next": map[string]any{"announcement": Version2, "from": t0 + 3600}},
			"credit_seq": 3, "carry": 0, "zaps": []any{map[string]any{"settled_at": t0, "seconds": 3600}}, "grace_used": map[string]any{}}})
	add("e newer and paid time over: the entitlement moves to e", CreditsInput{Versions: newer,
		Account: AccountJSON{Ent: ent(Version1, t0-100, nil), CreditSeq: 2},
		Steps:   []CreditStep{pay(60_000, t0, Version2, t0)}},
		map[string]any{"credited": true, "account": map[string]any{"entitlement": map[string]any{"announcement": Version2,
			"paid_until": t0 + 3600, "next": nil}, "credit_seq": 3, "carry": 0,
			"zaps": []any{map[string]any{"settled_at": t0, "seconds": 3600}}, "grace_used": map[string]any{}}})
	add("a passed next is folded before the payment is judged", CreditsInput{Versions: newer,
		Account: AccountJSON{Ent: ent(Version1, t0+3600, &CreditNextJSON{Announcement: Version2, From: t0 - 10}), CreditSeq: 2},
		Steps:   []CreditStep{pay(60_000, t0, Version2, t0)}},
		map[string]any{"credited": true, "account": map[string]any{"entitlement": map[string]any{"announcement": Version2,
			"paid_until": t0 + 7200, "next": nil}, "credit_seq": 3, "carry": 0,
			"zaps": []any{map[string]any{"settled_at": t0, "seconds": 3600}}, "grace_used": map[string]any{}}})
	add("e older than the pending next: held version-superseded", CreditsInput{Versions: raise,
		Account: AccountJSON{Ent: ent(Version1, t0+7200, &CreditNextJSON{Announcement: Version2, From: t0 + 3600}), CreditSeq: 2},
		Steps:   []CreditStep{pay(p1, t0+600, Version1, t0+600)}},
		map[string]any{"credited": false, "held": held("version-superseded", map[string]any{"superseded_by": Version2, "whole": true})})
	three := []VersionJSON{ver(Version1, t0-200_000, t0-200_000, p1), ver(Version2, t0-100_000, t0-100_000, 60_000), ver(v3, t0-50_000, t0-50_000, 70_000)}
	add("e newer than a pending next: held next-pending", CreditsInput{Versions: three,
		Account: AccountJSON{Ent: ent(Version1, t0+7200, &CreditNextJSON{Announcement: Version2, From: t0 + 3600}), CreditSeq: 2},
		Steps:   []CreditStep{pay(70_000, t0, v3, t0)}},
		map[string]any{"credited": false, "held": held("next-pending", map[string]any{"whole": true, "listed": true})})
	add("a held payment below one hour's price is not listed", CreditsInput{Versions: three,
		Account: AccountJSON{Ent: ent(Version1, t0+7200, &CreditNextJSON{Announcement: Version2, From: t0 + 3600}), CreditSeq: 2},
		Steps:   []CreditStep{pay(69_999, t0, v3, t0)}},
		map[string]any{"held": held("next-pending", map[string]any{"listed": false})})
	gc := func(pu U64) AccountJSON { return AccountJSON{Ent: ent(Version1, pu, nil), CreditSeq: 3} }
	now := U64(t0 + 600)
	add("grace budget and cap both bind, the grace budget smaller: one held entry, version-superseded", CreditsInput{Versions: raise,
		Account: gc(now + cap1 - 100_000), Steps: []CreditStep{pay(48*p1, now, Version1, now)}},
		map[string]any{"seconds": day, "held": held("version-superseded", map[string]any{"msat": 24 * p1})})
	add("grace budget and cap both bind, the cap smaller: over-cap", CreditsInput{Versions: raise,
		Account: gc(now + cap1 - 50_000), Steps: []CreditStep{pay(48*p1, now, Version1, now)}},
		map[string]any{"seconds": 50_000, "held": held("over-cap", nil)})
	add("grace budget and cap equal: over-cap", CreditsInput{Versions: raise,
		Account: gc(now + cap1 - day), Steps: []CreditStep{pay(48*p1, now, Version1, now)}},
		map[string]any{"seconds": day, "held": held("over-cap", nil)})
	add("a payment the cap leaves 0 s: held whole", CreditsInput{Versions: raise[:1],
		Account: gc(t0 + cap1), Steps: []CreditStep{pay(p1, t0, Version1, t0)}},
		map[string]any{"credited": false, "seconds": 0, "held": held("over-cap", map[string]any{"whole": true, "msat": p1})})
	add("a payment naming no version of the group: unmappable", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{pay(p1, t0, v3, t0)}}, map[string]any{"credited": false, "error": "unmappable",
		"held": held("unmappable", map[string]any{"listed": false})})
	// 2^64 − 1 boundaries: a credit that would wrap is refused (overflow), the account unchanged.
	add("now + cap past 2^64 − 1: refused overflow, account unchanged", CreditsInput{Versions: raise[:1],
		Account: AccountJSON{CreditSeq: 1, Carry: 7}, Steps: []CreditStep{pay(p1, top-cap1+1, Version1, top-cap1+1)}},
		map[string]any{"credited": false, "error": "overflow", "held": nil, "account": map[string]any{"credit_seq": 1, "carry": 7, "entitlement": nil}})
	add("now + cap exactly 2^64 − 1: credited", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{pay(p1, top-cap1, Version1, top-cap1)}},
		map[string]any{"credited": true, "seconds": 3600, "error": nil})
	add("paid_until 2^64 − 1: held whole over-cap, no wrap", CreditsInput{Versions: raise[:1],
		Account: AccountJSON{Ent: ent(Version1, top, nil), CreditSeq: 1}, Steps: []CreditStep{pay(p1, t0, Version1, t0)}},
		map[string]any{"credited": false, "held": held("over-cap", map[string]any{"whole": true})})
	topV := []VersionJSON{ver(Version1, 1, 1, p1), ver(Version2, 2, top, 60_000)}
	add("a newer version effective at 2^64 − 1, settled then: inside the grace, no wrap into a hold", CreditsInput{Versions: topV,
		Account: AccountJSON{Ent: ent(Version1, top-cap1, nil), CreditSeq: 1},
		Steps:   []CreditStep{pay(p1, top, Version1, top-cap1)}},
		map[string]any{"credited": true, "error": nil})
	add("held msat past 2^64 − 1 (2^64 − 1 msat plus a carry of 2^64 − 2 from a dearer version, at price 1, 1 s under the cap): refused overflow", CreditsInput{
		Versions: []VersionJSON{ver(Version1, 1, 1, 1)},
		Account:  AccountJSON{Ent: ent(Version1, t0+cap1-1, nil), CreditSeq: 1, Carry: top - 1},
		Steps:    []CreditStep{pay(top, t0, Version1, t0)}},
		map[string]any{"credited": false, "error": "overflow", "account": map[string]any{"carry": top - 1}})
	add("credit_seq at 2^64 − 1: refused overflow", CreditsInput{Versions: raise[:1],
		Account: AccountJSON{Ent: ent(Version1, t0, nil), CreditSeq: top}, Steps: []CreditStep{pay(p1, t0, Version1, t0)}},
		map[string]any{"credited": false, "error": "overflow"})
	// A 0-s limit holds the payment whole, whatever its worth (P3F2-6, P3R2-MON-02).
	add("the cap leaves 0 s, 13 msat (0 s by its price alone): held whole, carry unchanged", CreditsInput{Versions: raise[:1],
		Account: gc(t0 + cap1), Steps: []CreditStep{pay(13, t0, Version1, t0)}},
		map[string]any{"credited": false, "seconds": 0, "held": held("over-cap", map[string]any{"whole": true, "msat": 13, "listed": false}),
			"account": map[string]any{"carry": 0, "credit_seq": 3}})
	add("the cap leaves 0 s, 14 msat: held whole", CreditsInput{Versions: raise[:1],
		Account: gc(t0 + cap1), Steps: []CreditStep{pay(14, t0, Version1, t0)}},
		map[string]any{"credited": false, "held": held("over-cap", map[string]any{"whole": true, "msat": 14})})
	// Once by payment hash (P3F2-5, P3R2-MON-04).
	again := pay(p1, t0, Version1, t0)
	again2 := again
	again2.Now = t0 + 60
	add("the same payment hash twice: credited once, the second refused duplicate with the account unchanged", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{again, again2}},
		map[string]any{"credited": true, "seconds": 3600},
		map[string]any{"credited": false, "error": "duplicate", "held": nil, "account": map[string]any{"credit_seq": 1}})
	wholeAgain := pay(p1, t0, Version1, t0)
	add("a whole-held payment re-delivered: held once, the second refused duplicate", CreditsInput{Versions: raise[:1],
		Account: gc(t0 + cap1), Steps: []CreditStep{wholeAgain, wholeAgain}},
		map[string]any{"credited": false, "held": held("over-cap", map[string]any{"whole": true})},
		map[string]any{"credited": false, "error": "duplicate", "held": nil})
	old := pay(p1, t0, Version1, t0+cap1)
	add("settled a cap before the time of crediting: refused payment-horizon (it cannot be told from a replay)", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{old}}, map[string]any{"credited": false, "error": "payment-horizon", "held": nil})
	late := pay(p1, t0, Version1, t0+cap1-1)
	add("settled a cap less 1 s before: credited", CreditsInput{Versions: raise[:1], Steps: []CreditStep{late}},
		map[string]any{"credited": true, "error": nil})
	// P3R3-MON-02 (P3F3-6): a hash is kept the largest cap (400 d) after its settled_at, whatever the cap of the
	// call: a cap raised later never reopens a replay.
	maxCap := U64(400 * day)
	first, second, third := pay(p1, t0, Version1, t0), pay(2*p1, t0+cap1, Version1, t0+cap1), pay(3*p1, t0+maxCap, Version1, t0+maxCap)
	add("a hash is kept 400 d (the largest cap) after its settled_at, past the cap of the call, then dropped", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{first, second, third}},
		map[string]any{"credited": true, "account": map[string]any{"payments": []any{map[string]any{"settled_at": t0}}}},
		map[string]any{"credited": true, "account": map[string]any{"payments": []any{map[string]any{"settled_at": t0}, map[string]any{"settled_at": t0 + cap1}}}},
		map[string]any{"credited": true, "account": map[string]any{"payments": []any{map[string]any{"settled_at": t0 + cap1}, map[string]any{"settled_at": t0 + maxCap}}}})
	a1, b1 := pay(p1, t0, Version1, t0), pay(2*p1, t0+35*day, Version1, t0+35*day)
	a2 := a1
	a2.Now, a2.Cap = t0+36*day, 60*day
	add("a payment credited under a 31-d cap, re-delivered 36 d later under a 60-d cap: refused duplicate (the hash outlives the cap)", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{a1, b1, a2}},
		map[string]any{"credited": true, "seconds": 3600},
		map[string]any{"credited": true},
		map[string]any{"credited": false, "error": "duplicate", "held": nil, "excess": nil, "account": map[string]any{"credit_seq": 2}})
	// P3R4-MON-01 (P3F4-4): a hash the account holds is a duplicate whatever its age — looked up before the horizon,
	// so a re-delivery past the cap is never left for a manual credit that would pay it twice.
	c1, c2 := pay(p1, t0, Version1, t0), pay(p1, t0, Version1, t0+36*day)
	add("credited at T0, re-delivered at T0 + 36 d under a 31-d cap: refused duplicate (the hash first), not payment-horizon", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{c1, c2}},
		map[string]any{"credited": true, "seconds": 3600},
		map[string]any{"credited": false, "error": "duplicate", "held": nil, "excess": nil, "account": map[string]any{"credit_seq": 1}})
	// P3R4-MON-02: a cap outside 31 to 400 days credits nothing, the account unchanged.
	for _, cs := range []uint64{0, 31*day - 1, 400*day + 1} {
		bad := pay(p1, t0, Version1, t0)
		bad.Cap = U64(cs)
		add(fmt.Sprintf("a credit cap of %d s (outside 31 to 400 days): refused cap-range, the account unchanged", cs), CreditsInput{Versions: raise[:1],
			Steps: []CreditStep{bad}}, map[string]any{"credited": false, "error": "cap-range", "held": nil, "excess": nil, "account": map[string]any{"credit_seq": 0}})
	}
	// Received above the zap request's amount (P3F2-5, P3R2-MON-05).
	over := pay(p1, t0, Version1, t0)
	over.Payment.ReceivedMsat = 3 * p1
	add("received 3 × the invoice: credited at the zap request's amount, 2 hours' worth held overpaid, listed", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{over}}, map[string]any{"credited": true, "seconds": 3600, "held": nil,
		"excess": map[string]any{"reason": "overpaid", "msat": 2 * p1, "listed": true}})
	tip := pay(p1, t0, Version1, t0)
	tip.Payment.ReceivedMsat = p1 + 1
	add("received 1 msat above the invoice: the 1 msat held overpaid, not listed", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{tip}}, map[string]any{"credited": true, "excess": map[string]any{"msat": 1, "listed": false}})
	// P3R3-MON-01 (P3F3-6): the excess is held overpaid whatever the payment's fate: an unmappable payment (not
	// listed: no price to weigh it by) and a whole hold too.
	unm := pay(p1, t0, v3, t0)
	unm.Payment.ReceivedMsat = 3 * p1
	add("unmappable, received 3 × the invoice: held whole, the excess held overpaid (not listed), the hash taken", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{unm, unm}},
		map[string]any{"credited": false, "error": "unmappable", "held": held("unmappable", map[string]any{"msat": p1, "whole": true, "listed": false}),
			"excess": map[string]any{"reason": "overpaid", "msat": 2 * p1, "listed": false}, "account": map[string]any{"payments": []any{map[string]any{"settled_at": t0}}}},
		map[string]any{"credited": false, "error": "duplicate", "held": nil, "excess": nil})
	sup := pay(p1, t0+1201, Version1, t0+1201)
	sup.Payment.ReceivedMsat = 2 * p1
	add("version-superseded whole hold, received 2 × the invoice: the whole held and the excess held overpaid", CreditsInput{Versions: raise, Account: running,
		Steps: []CreditStep{sup}},
		map[string]any{"credited": false, "error": nil, "held": held("version-superseded", map[string]any{"msat": p1, "whole": true, "superseded_by": Version2}),
			"excess": map[string]any{"reason": "overpaid", "msat": p1, "listed": true}})
	short := pay(p1, t0, Version1, t0)
	short.Payment.ReceivedMsat = p1 - 1
	add("received below the invoice: refused received, nothing taken", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{short}}, map[string]any{"credited": false, "error": "received", "account": map[string]any{"payments": []any{}}})
	// One refusal order (P3F5-7, P3R5-UX-01): cap-range, overflow, duplicate, payment-horizon, unmappable, received.
	unm1 := pay(p1, t0, v3, t0)
	add("an unmappable payment re-delivered: held whole once, the second refused duplicate (never listed for refund twice)", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{unm1, unm1}},
		map[string]any{"credited": false, "error": "unmappable", "held": held("unmappable", map[string]any{"msat": p1, "whole": true})},
		map[string]any{"credited": false, "error": "duplicate", "held": nil, "excess": nil, "account": map[string]any{"payments": []any{map[string]any{"settled_at": t0}}}})
	unmShort := pay(p1, t0, v3, t0)
	unmShort.Payment.ReceivedMsat = p1 - 1
	add("an unmappable payment received below the invoice: unmappable before received, held whole at what arrived", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{unmShort}},
		map[string]any{"credited": false, "error": "unmappable", "held": held("unmappable", map[string]any{"msat": p1 - 1, "whole": true}), "excess": nil})
	add("credited, then the same hash reported received below the invoice: duplicate before received", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{again, short}},
		map[string]any{"credited": true},
		map[string]any{"credited": false, "error": "duplicate", "account": map[string]any{"credit_seq": 1}})
	oldShort := old
	oldShort.Payment.ReceivedMsat = p1 - 1
	add("settled a cap before and received below the invoice: payment-horizon before received", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{oldShort}}, map[string]any{"credited": false, "error": "payment-horizon"})
	capShort := short
	capShort.Cap = 0
	add("a cap of 0 and received below the invoice: cap-range first", CreditsInput{Versions: raise[:1],
		Steps: []CreditStep{capShort}}, map[string]any{"credited": false, "error": "cap-range"})
	fo := ver(Version1, t0-1000, t0-1000, 0)
	fo.Hourly = false
	add("a payment naming a fee-only version: unmappable", CreditsInput{Versions: []VersionJSON{fo},
		Steps: []CreditStep{pay(p1, t0, Version1, t0)}}, map[string]any{"error": "unmappable"})
}

// Prepaid used by the adjustment, fold and digest vectors.
func prepaid(ann string, pu, seq uint64, next *NextJSON) PrepaidJSON {
	return PrepaidJSON{Announcement: ann, PaidUntil: pu, CreditSeq: seq, Next: next, Credits: []CreditJSON{}, Held: []HeldJSON{}}
}

func adjustBody(pu uint64, seq uint64) AdjustmentBodyJSON {
	k := XOnly(Client)
	return AdjustmentBodyJSON{AdjustID: "adj-1", Key: hx(k[:]), Group: Group,
		Prepaid: prepaid(Version1, pu, 0, nil), CreditSeq: seq, Reason: "decrease", CreatedAt: t0,
		Previous: pu + 3600, Seconds: -3600}
}

func adjustEvent(body []byte, announcer string, signer string, f func(*nip01.Event)) json.RawMessage {
	ev := snp07.NewAdjustmentEvent(body, announcer, time.Unix(int64(t0), 0))
	if f != nil {
		f(ev)
	}
	if err := ev.Sign(signer); err != nil {
		panic(err)
	}
	raw, _ := json.Marshal(ev)
	return raw
}

func genAdjust(b *builder) {
	an := XOnly(Announcer)
	ann := hx(an[:])
	op := XOnly(Operator)
	ops := []string{hx(op[:])}
	bj := adjustBody(t0+1000, 5+snp07.AdjustmentHeadroom)
	body, err := snp07.AdjustmentBytes(BodyFromJSON(bj))
	if err != nil {
		panic(err)
	}
	add := func(name string, ev json.RawMessage, body []byte, announcer string, err string) {
		w := map[string]any{"error": nil}
		if err != "" {
			w["error"] = err
		}
		b.add("adjust", name, AdjustInput{Event: ev, Body: hx(body), Announcer: announcer, Operators: ops}, w)
	}
	add("signed by an operator key", adjustEvent(body, ann, Hex(Operator), nil), body, ann, "")
	add("signed by the announcer", adjustEvent(body, ann, Hex(Announcer), nil), body, ann, "")
	add("signed by another key", adjustEvent(body, ann, Hex(Client), nil), body, ann, "adjust-signer")
	other := adjustBody(t0+2000, 5+snp07.AdjustmentHeadroom)
	ob, _ := snp07.AdjustmentBytes(BodyFromJSON(other))
	add("the body altered after signing: payload mismatch", adjustEvent(body, ann, Hex(Operator), nil), ob, ann, "adjust-event")
	oa := XOnly(OtherAnnoun)
	add("u names another announcer", adjustEvent(body, hx(oa[:]), Hex(Operator), nil), body, ann, "adjust-event")
	unk := append(append([]byte{}, body...), unknownField(99)...)
	add("an unknown field in the body (signed over): not canonical", adjustEvent(unk, ann, Hex(Operator), nil), unk, ann, "adjust-body")
	withSeq := BodyFromJSON(bj)
	withSeq.GetPrepaid().CreditSeq = 9
	ws, _ := proto.MarshalOptions{Deterministic: true}.Marshal(withSeq)
	add("a Prepaid with more than announcement, paid_until and next", adjustEvent(ws, ann, Hex(Operator), nil), ws, ann, "adjust-body")
	reord := reorder(body)
	add("fields out of number order (signed over): not canonical", adjustEvent(reord, ann, Hex(Operator), nil), reord, ann, "adjust-body")
	add("kind 1, not 27235", adjustEvent(body, ann, Hex(Operator), func(e *nip01.Event) { e.Kind = 1 }), body, ann, "adjust-event")
	// P3F11-2: sig is outside the id, so anyone can re-case it; SNP-01 reads only 128 lowercase hex.
	add("the operator's adjustment with its sig in upper case", UpperSig(adjustEvent(body, ann, Hex(Operator), nil)), body, ann, "adjust-event")
	// The signed change (P3R1-AUD-10): seconds = paid_until − previous_paid_until, negative for a decrease.
	delta := func(name string, f func(*AdjustmentBodyJSON), err string) {
		j := adjustBody(t0+1000, 5+snp07.AdjustmentHeadroom)
		f(&j)
		raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(BodyFromJSON(j))
		if c, cerr := snp07.AdjustmentBytes(BodyFromJSON(j)); cerr == nil {
			raw = c
		}
		add(name, adjustEvent(raw, ann, Hex(Operator), nil), raw, ann, err)
	}
	delta("seconds one off paid_until − previous_paid_until", func(j *AdjustmentBodyJSON) { j.Seconds = -3599 }, "adjust-body")
	delta("a decrease that raises the time", func(j *AdjustmentBodyJSON) { j.Previous, j.Seconds = t0+999, 1 }, "adjust-body")
	delta("a decrease without its previous_paid_until", func(j *AdjustmentBodyJSON) { j.Previous, j.Seconds = 0, 0 }, "adjust-body")
	other32 := XOnly(Miner)
	cp := hx(other32[:])
	delta("a transfer's raise on the new key: positive seconds", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds, j.Counterpart = "transfer", t0, 1000, cp
	}, "")
	delta("a transfer's lowered side: negative seconds, the new key as counterpart", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Counterpart = "transfer", cp
	}, "")
	// V1-XFER: a transfer names the other key; a decrease names none.
	delta("a transfer without its counterpart: no canonical form", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds = "transfer", t0, 1000
	}, "adjust-body")
	delta("a transfer whose counterpart is its own key: no canonical form", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds, j.Counterpart = "transfer", t0, 1000, j.Key
	}, "adjust-body")
	delta("a transfer with a 31-byte counterpart: no canonical form", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds, j.Counterpart = "transfer", t0, 1000, cp[:62]
	}, "adjust-body")
	delta("a decrease naming a counterpart: no canonical form", func(j *AdjustmentBodyJSON) { j.Counterpart = cp }, "adjust-body")
	delta("a transfer of nothing", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds, j.Counterpart = "transfer", t0+1000, 0, cp
	}, "adjust-body")
	delta("a reason outside decrease | transfer (\"correction\"), positive seconds: no canonical form", func(j *AdjustmentBodyJSON) {
		j.Reason, j.Previous, j.Seconds = "correction", t0, 1000
	}, "adjust-body")
	delta("an empty reason: no canonical form", func(j *AdjustmentBodyJSON) { j.Reason, j.Previous, j.Seconds = "", t0, 1000 }, "adjust-body")
	add("method GET", adjustEvent(body, ann, Hex(Operator), func(e *nip01.Event) {
		for _, t := range e.Tags {
			if t[0] == "method" {
				t[1] = "GET"
			}
		}
	}), body, ann, "adjust-event")

	order := []string{v0, Version1, Version2}
	check := func(name string, held uint64, entry PrepaidJSON, body AdjustmentBodyJSON, now uint64, v string) {
		b.add("adjust_check", name, AdjustCheckInput{HeldCreditSeq: held, Entry: entry, Body: body, Now: now, Order: order},
			map[string]any{"verdict": v})
	}
	seq := uint64(5 + snp07.AdjustmentHeadroom)
	check("the entry equal to the body, credit_seq + 1: applies", 5, prepaid(Version1, t0+1000, seq+1, nil), bj, t0, "applies")
	check("credits after it add their seconds to the body's paid_until: applies", 5, prepaid(Version1, t0+4600, seq+2, nil), bj, t0, "applies")
	check("the entry's paid_until below the body's: adjustment-mismatch", 5, prepaid(Version1, t0+999, seq+1, nil), bj, t0, "mismatch")
	check("the entry's version older than the body's: adjustment-mismatch", 5, prepaid(v0, t0+1000, seq+1, nil), bj, t0, "mismatch")
	check("the entry's credit_seq not above the body's: adjustment-mismatch", 5, prepaid(Version1, t0+1000, seq, nil), bj, t0, "mismatch")
	check("an adjustment at or below the held credit_seq: ignored", seq, prepaid(Version1, t0+1000, seq+1, nil), bj, t0, "ignored")
	nb := adjustBody(t0+1000, seq)
	nb.Prepaid.Announcement = Version2
	check("the entry's next (from ≤ now + 60 s) counts as its announcement: applies", 5,
		prepaid(Version1, t0+1000, seq+1, &NextJSON{Announcement: Version2, From: t0 + 60}), nb, t0, "applies")
	check("…but a next from now + 61 s does not", 5,
		prepaid(Version1, t0+1000, seq+1, &NextJSON{Announcement: Version2, From: t0 + 61}), nb, t0, "mismatch")

	fold := func(name string, h, e PrepaidJSON, now uint64, isFold bool) {
		b.add("fold", name, FoldInput{Held: h, Entry: e, Now: now}, map[string]any{"is_fold": isFold})
	}
	hp := prepaid(Version1, t0+3600, 7, &NextJSON{Announcement: Version2, From: t0 + 60})
	fold("the fold at equal credit_seq, next.from = now + 60 s: accepted", hp, prepaid(Version2, t0+3600, 7, nil), t0, true)
	fold("next.from = now + 61 s: not yet a fold", hp, prepaid(Version2, t0+3600, 7, nil), t0-1, false)
	fold("paid_until changed: not a fold", hp, prepaid(Version2, t0+3601, 7, nil), t0, false)
	fold("next kept: not a fold", hp, hp, t0, false)
	fold("passed next, folded by hashubd at now", prepaid(Version1, t0+3600, 7, &NextJSON{Announcement: Version2, From: t0}),
		prepaid(Version2, t0+3600, 7, nil), t0, true)
}

// reorder moves the encoding's first field to its end.
func reorder(b []byte) []byte {
	_, t, l := protowire.ConsumeTag(b)
	m := protowire.ConsumeFieldValue(0, t, b[l:])
	first := b[:l+m]
	return append(append([]byte{}, b[l+m:]...), first...)
}

func genDigest(b *builder) {
	k1, k2 := XOnly(Client), XOnly(Miner)
	e1 := prepaid(Version1, t0+3600, 3, nil)
	e1.Credits = []CreditJSON{{CreditSeq: 3, Zap: fmt.Sprintf("%064x", 1), SettledAt: t0, Seconds: 3600},
		{CreditSeq: 2, ManualReason: "outage", ManualHash: fmt.Sprintf("%064x", 2), SettledAt: t0 - 10, Seconds: -600}}
	e1.Carry = 1234
	e2 := prepaid(Version2, t0+7200, 65_540, &NextJSON{Announcement: v3, From: t0 + 3600})
	e2.Held = []HeldJSON{{PaymentHash: fmt.Sprintf("%064x", 3), Msat: 70_000, Reason: 3, HeldAt: t0, SettledAt: t0 - 5}}
	e3 := prepaid(Version1, t0+100, 1, nil)
	in := DigestInput{Entries: []DigestEntry{{Key: hx(k1[:]), Group: Group, Prepaid: e1}, {Key: hx(k2[:]), Group: Group, Prepaid: e2},
		{Key: hx(k1[:]), Group: "other-group", Prepaid: e3}}, Remove: 1}
	b.add("digest", "three live entries, then the second removed (the sum of the other two)", in, nil)
	swap := in
	swap.Entries = []DigestEntry{in.Entries[2], in.Entries[0], in.Entries[1]}
	swap.Remove = 2
	b.add("digest", "the same entries in another order: the same digest", swap, nil)
}

func genZap(b *builder) {
	an := XOnly(Announcer)
	ann := hx(an[:])
	const order = "0123456789abcdef0123456789abcdef"
	base := ZapInput{Announcer: ann, Version: Version1, Group: Group, Order: order, Msat: 24 * p1, ZapRelays: []string{"wss://zap.example.com"},
		Own: []string{"wss://zap.example.com", "wss://r1", "wss://r2", "wss://r3", "wss://r4", "wss://r5", "wss://r6", "wss://r7", "wss://r8", "wss://r9"}}
	b.add("zap", "access zap request: p, amount, relays (the Zap's first, then at most 8 of the payer's), e, group, order", base,
		map[string]any{"e": Version1, "group": Group, "order": order, "error": nil})
	read := func(name string, tags [][]string, err string) {
		in := base
		in.Read = tags
		w := map[string]any{"error": err}
		if err == "" {
			w = map[string]any{"error": nil, "order": order}
		}
		b.add("zap", name, in, w)
	}
	o := []string{"order", order}
	read("two p tags", [][]string{{"p", ann}, {"p", ann}, {"e", Version1}, {"group", Group}, o}, "access-zap")
	read("p not the announcer", [][]string{{"p", v0}, {"e", Version1}, {"group", Group}, o}, "access-zap")
	read("no group", [][]string{{"p", ann}, {"e", Version1}, o}, "access-zap")
	read("two e tags", [][]string{{"p", ann}, {"e", Version1}, {"e", Version2}, {"group", Group}, o}, "access-zap")
	read("no order", [][]string{{"p", ann}, {"e", Version1}, {"group", Group}}, "access-zap")
	read("two order tags", [][]string{{"p", ann}, {"e", Version1}, {"group", Group}, o, {"order", "fedcba9876543210fedcba9876543210"}}, "access-zap")
	read("an order of 31 hex characters", [][]string{{"p", ann}, {"e", Version1}, {"group", Group}, {"order", order[:31]}}, "access-zap")
	read("an all-zero order (no order)", [][]string{{"p", ann}, {"e", Version1}, {"group", Group}, {"order", "00000000000000000000000000000000"}}, "access-zap")
	read("an order in uppercase hex", [][]string{{"p", ann}, {"e", Version1}, {"group", Group}, {"order", "0123456789ABCDEF0123456789ABCDEF"}}, "access-zap")
	read("an order of 32 hex characters, the tags in another order: read", [][]string{o, {"group", Group}, {"e", Version1}, {"p", ann}}, "")
}

func genRefusals(b *builder) {
	// The classes of SNP-07 §Refusals for the codes a client meets on SubmitBlock and BlockStatus.
	classes := map[string]string{
		snp07.CodeTemplateUnknown: "fault", snp07.CodeRateLimited: "fault", snp07.CodeBlockMalformed: "request",
		snp07.CodeCoinbaseMismatch: "request", snp07.CodeTargetNotMet: "request", snp07.CodeBlockUnknown: "request",
		snp07.CodeBlockExpired: "request", snp07.CodeRefusedRequest: "request", snp07.CodeAuthInvalid: "config", snp07.CodeAuthReplayed: "fault",
		snp07.CodeSubscriptionEnded: "ineligible", snp07.CodeCapacityFull: "ineligible", snp07.CodeStreamReplaced: "fault",
	}
	for _, c := range snp07.V1Codes() {
		w := map[string]any{"downgrade": c, "round_trip": true}
		if cl, ok := classes[c]; ok {
			w["class"] = cl
		}
		b.add("refusals", c, RefusalInput{Code: c, Metadata: map[string]string{}}, w)
	}
	b.add("refusals", "group-unknown with why = served-elsewhere: fault", RefusalInput{Code: snp07.CodeGroupUnknown,
		Metadata: map[string]string{"why": "served-elsewhere"}}, map[string]any{"class": "fault"})
	b.add("refusals", "a post-v1 code to a client without its feature: refused-fault, and fault", RefusalInput{Code: "quota-moved",
		Metadata: map[string]string{}}, map[string]any{"class": "fault", "downgrade": "refused-fault", "grpc": 14})
	b.add("refusals", "metadata.class never decides: a client's own table does", RefusalInput{Code: snp07.CodeKeyBlocked,
		Metadata: map[string]string{"class": "fault"}}, map[string]any{"class": "ineligible"})
	// The reaction per method (P3R1-UX-03): a submission or a lookup refused for itself is final for that request
	// alone; rate-limited follows the method's rule.
	react := func(method, code string, md map[string]string, class string, resubmit bool, retry int) {
		if md == nil {
			md = map[string]string{}
		}
		b.add("refusals", method+" "+code+func() string {
			if v, ok := md["retry_after"]; ok {
				return " retry_after " + v
			}
			return ""
		}(), RefusalInput{Code: code, Metadata: md, Method: method},
			map[string]any{"reaction": map[string]any{"class": class, "resubmit": resubmit, "retry_after": retry}})
	}
	react("SubmitBlock", snp07.CodeBlockMalformed, nil, "request", false, 0)
	react("SubmitBlock", snp07.CodeCoinbaseMismatch, nil, "request", false, 0)
	react("SubmitBlock", snp07.CodeTargetNotMet, nil, "request", false, 0)
	react("SubmitBlock", snp07.CodeTemplateUnknown, nil, "fault", true, 0)
	react("SubmitBlock", snp07.CodeRateLimited, map[string]string{"retry_after": "30"}, "fault", true, 0)
	react("SubmitBlock", snp07.CodeUnavailableStorage, nil, "fault", true, 0)
	// A refusal the client's own check of its submission (OwnCheck) does not reproduce is false: a fault (P3F2-4).
	own := func(code, ownCode, class string, resubmit bool) {
		o := ownCode
		b.add("refusals", "SubmitBlock "+code+", own check "+map[bool]string{true: "passes", false: ownCode}[ownCode == ""],
			RefusalInput{Code: code, Metadata: map[string]string{}, Method: "SubmitBlock", Own: &o},
			map[string]any{"reaction": map[string]any{"class": class, "resubmit": resubmit, "retry_after": 0}})
	}
	own(snp07.CodeCoinbaseMismatch, "", "fault", true)
	own(snp07.CodeCoinbaseMismatch, snp07.CodeCoinbaseMismatch, "request", false)
	own(snp07.CodeBlockMalformed, snp07.CodeCoinbaseMismatch, "fault", true)
	own(snp07.CodeBlockMalformed, snp07.CodeBlockMalformed, "request", false)
	own(snp07.CodeTargetNotMet, "", "fault", true)
	own(snp07.CodeTargetNotMet, snp07.CodeTargetNotMet, "request", false)
	own(snp07.CodeTemplateUnknown, "", "fault", true)
	react("BlockStatus", snp07.CodeBlockUnknown, nil, "request", false, 0)
	react("BlockStatus", snp07.CodeBlockExpired, nil, "request", false, 0)
	react("WorkStream", snp07.CodeRateLimited, map[string]string{"retry_after": "300"}, "fault", false, 60)
	react("ChainInfo", snp07.CodeRateLimited, map[string]string{"retry_after": "300"}, "fault", false, 300)
	react("WorkStream", snp07.CodeDraining, map[string]string{"retry_after": "90"}, "fault", false, 60)
	react("WorkStream", snp07.CodeSubscriptionEnded, nil, "ineligible", false, 0)
	react("WorkStream", snp07.CodeAddressInvalid, map[string]string{"chain": "flokicoin-regtest", "why": "address_type"}, "config", false, 0)
	react("SubmitBlock", "quota-moved", nil, "fault", true, 0)
}

// strs writes every integer of a want as its decimal string: the credits and order_fit sections carry integers as
// strings (U64).
func strs(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = strs(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = strs(e)
		}
		return out
	case int:
		return fmt.Sprint(x)
	case uint64:
		return fmt.Sprint(x)
	case uint32:
		return fmt.Sprint(x)
	case int64:
		return fmt.Sprint(x)
	}
	return v
}

// transferEvent is a transfer request to `to` for announcer, signed by signer at created; f edits it before signing.
func transferEvent(to [32]byte, announcer, signer string, created uint64, f func(*nip01.Event)) json.RawMessage {
	ev := snp07.NewTransferRequestEvent(to, announcer, time.Unix(int64(created), 0))
	if f != nil {
		f(ev)
	}
	if err := ev.Sign(signer); err != nil {
		panic(err)
	}
	raw, _ := json.Marshal(ev)
	return raw
}

func genTransferRequest(b *builder) {
	an := XOnly(Announcer)
	ann := hx(an[:])
	to := XOnly(Miner)
	add := func(name string, ev json.RawMessage, now uint64, err string) {
		w := map[string]any{"error": nil}
		if err != "" {
			w["error"] = err
		}
		b.add("transfer_request", name, TransferRequestInput{Event: ev, Announcer: ann, Now: now}, w)
	}
	setTag := func(k, v string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			for _, t := range e.Tags {
				if t[0] == k {
					t[1] = v
				}
			}
		}
	}
	add("the client's key asks to move its paid time to the new key", transferEvent(to, ann, Hex(Client), t0, nil), t0, "")
	add("7 days old: still valid", transferEvent(to, ann, Hex(Client), t0, nil), t0+7*86400, "")
	add("7 days + 1 s old", transferEvent(to, ann, Hex(Client), t0, nil), t0+7*86400+1, "transfer-time")
	add("10 min ahead: still valid", transferEvent(to, ann, Hex(Client), t0+600, nil), t0, "")
	add("10 min + 1 s ahead", transferEvent(to, ann, Hex(Client), t0+601, nil), t0, "transfer-time")
	oa := XOnly(OtherAnnoun)
	add("u names another announcer", transferEvent(to, hx(oa[:]), Hex(Client), t0, nil), t0, "transfer-request")
	other := XOnly(Operator)
	add("p swapped after the payload was hashed", transferEvent(to, ann, Hex(Client), t0, setTag("p", hx(other[:]))), t0, "transfer-request")
	self := XOnly(Client)
	add("the new key is the signer", transferEvent(self, ann, Hex(Client), t0, nil), t0, "transfer-request")
	add("p in upper case", transferEvent(to, ann, Hex(Client), t0, setTag("p", strings.ToUpper(hx(to[:])))), t0, "transfer-request")
	add("no p tag", transferEvent(to, ann, Hex(Client), t0, func(e *nip01.Event) {
		var keep [][]string
		for _, t := range e.Tags {
			if t[0] != "p" {
				keep = append(keep, t)
			}
		}
		e.Tags = keep
	}), t0, "transfer-request")
	add("two p tags", transferEvent(to, ann, Hex(Client), t0, func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"p", hx(other[:])}) }), t0, "transfer-request")
	add("method GET", transferEvent(to, ann, Hex(Client), t0, setTag("method", "GET")), t0, "transfer-request")
	add("kind 1, not 27235", transferEvent(to, ann, Hex(Client), t0, func(e *nip01.Event) { e.Kind = 1 }), t0, "transfer-request")
	add("an adjustment's u, not a transfer's", transferEvent(to, ann, Hex(Client), t0, setTag("u", snp07.AdjustURLPrefix+ann)), t0, "transfer-request")
	add("content not empty", transferEvent(to, ann, Hex(Client), t0, func(e *nip01.Event) { e.Content = "x" }), t0, "transfer-request")
	add("its sig in upper case", UpperSig(transferEvent(to, ann, Hex(Client), t0, nil)), t0, "transfer-request")
}
