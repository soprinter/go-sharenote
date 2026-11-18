package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/foundtest"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp08"
	"github.com/soprinter/go-sharenote/v3/types"
)

// ------------------------------------------------------------------------------------------------------- SNP-08

var (
	h64a = strings.Repeat("a", 64)
	h64e = strings.Repeat("e", 64)
	// offA and offB are the event ids of two SNP-04 offers a guest works under (a balance names its offer).
	offA = strings.Repeat("af", 32)
	offB = strings.Repeat("bf", 32)
	h64b = strings.Repeat("b", 64)
)

func rigRumor(tags [][]string) nip01.Event {
	ev := nip01.Event{PubKey: pub(rigSK), CreatedAt: created, Kind: snp08.KindReport, Tags: tags, Content: ""}
	ev.ID = evt.ID(&ev)
	return ev
}

func ownerReport(extra ...[]string) [][]string {
	return append([][]string{{"e", h64e}, {"state", "mining", "1731000000"}, {"work", "ask"}, {"d", h64a}, {"queue", "1"},
		{"rate", "scrypt-aux", "3000"}, {"workers", "2"},
		{"worker", "w1", "scrypt-aux", "1000", "1731000100"}, {"since", "w1", "1731000000"}, {"shares", "w1", "10", "1", "0"},
		{"reject", "w1", "low-diff", "1"}, {"diff", "w1", "12z00"},
		{"worker", "w2", "scrypt-aux", "2000", "1731000101"}}, extra...)
}

func guestReport(extra ...[]string) [][]string {
	return append([][]string{{"e", h64e}, {"state", "standby", "1731000000"}, {"rate", "scrypt-aux", "1000"}, {"workers", "1"},
		{"worker", "asic1", "scrypt-aux", "1000", "1731000100"},
		{"balance", offA, "chain-sat", "flokicoin", "1000", "400", "600", "no-pay-address"},
		{"balance", offA, "lightning-msat", "", "5000", "5000", "0"},
		{"found", "dogecoin", h64a, "pending"}}, extra...)
}

func drop(tags [][]string, names ...string) [][]string {
	return slices.DeleteFunc(slices.Clone(tags), func(t []string) bool { return len(t) > 0 && slices.Contains(names, t[0]) })
}

// rv is a valid report's outcome.
func rv(state, work any, workers []any, balances, found []any, skipped ...any) obj {
	if balances == nil {
		balances = []any{}
	}
	if found == nil {
		found = []any{}
	}
	return obj{"valid": true, "state": state, "work": work, "workers": workers, "balances": balances, "found": found,
		"skipped": append([]any{}, skipped...)}
}

var invalidReport = obj{"valid": false, "state": nil, "work": nil, "workers": nil, "balances": nil, "found": nil, "skipped": nil}

func snp08File() *file {
	f := &file{snp: "SNP-08 (P3)", about: "Reports (kind 1730) as an owner or a guest reads them: state, work, per-worker since/shares/" +
		"reject/diff, balance per offer in sharenote.types.v1 Amount units with the no-pay-address/cap-reached/below-min flags, found by ChainId, the extension " +
		"rule; who a rig takes a request from (guests request, never ask); a rig's view scoped to an owner or a guest; guest " +
		"intervals and the 10-minute end; found events (kind 1732) with the reader's checks. The legacy reports (mining tag) " +
		"ported to state and work."}
	owner, guest := "owner", "guest"
	ownerWorkers := []any{"w1", "w2"}
	guestBal := []any{[]any{offA, "chain-sat", "flokicoin", "1000", "400", "600", []any{"no-pay-address"}}, []any{offA, "lightning-msat", "", "5000", "5000", "0", []any{}}}
	guestFound := []any{[]any{"dogecoin", h64a, "pending"}}
	rep := func(name, scope string, tags [][]string, expect obj) {
		f.add("report: "+name, "report", obj{"rumor": rigRumor(tags), "scope": scope}, expect)
	}
	ownerOK := rv("mining", "ask", ownerWorkers, nil, nil)
	guestOK := rv("standby", nil, []any{"asic1"}, guestBal, guestFound)

	rep("an owner's report", owner, ownerReport(), ownerOK)
	rep("a guest's report", guest, guestReport(), guestOK)
	rep("an owner's report read by a guest (work, d, queue)", guest, ownerReport(), invalidReport)
	rep("a guest's report read by an owner (no work, no queue)", owner, guestReport(), invalidReport)
	// state
	rep("no state", owner, drop(ownerReport(), "state"), invalidReport)
	rep("two states, mining and standby (spoofing)", owner, ownerReport([]string{"state", "standby", "1"}), invalidReport)
	rep("state without since", owner, append(drop(ownerReport(), "state"), []string{"state", "mining"}), invalidReport)
	rep("state since 2^53", owner, append(drop(ownerReport(), "state"), []string{"state", "mining", "9007199254740992"}), invalidReport)
	rep("state since a leading zero", owner, append(drop(ownerReport(), "state"), []string{"state", "mining", "01"}), invalidReport)
	rep("state since 2^53 - 1", owner, append(drop(ownerReport(), "state"), []string{"state", "mining", "9007199254740991"}), ownerOK)
	rep("state an unknown value: skipped, the rest kept", owner, append(drop(ownerReport(), "state"), []string{"state", "paused", "x"}),
		rv(nil, "ask", ownerWorkers, nil, nil, "state"))
	rep("state uppercase: an unknown value", owner, append(drop(ownerReport(), "state"), []string{"state", "MINING", "1"}),
		rv(nil, "ask", ownerWorkers, nil, nil, "state"))
	rep("state with a trailing element", owner, append(drop(ownerReport(), "state"), []string{"state", "mining", "1", "later"}), ownerOK)
	rep("the mining tag of an earlier draft, no state", owner, append(drop(ownerReport(), "state", "work"), []string{"mining", "ask"}), invalidReport)
	// work, d, queue
	rep("owner: no work", owner, drop(ownerReport(), "work"), invalidReport)
	rep("owner: two works", owner, ownerReport([]string{"work", "usual"}), invalidReport)
	rep("owner: work an unknown value: skipped", owner, append(drop(ownerReport(), "work"), []string{"work", "lease"}),
		rv("mining", nil, ownerWorkers, nil, nil, "work"))
	rep("owner: d with work usual (an ask spoofed)", owner, append(drop(ownerReport(), "work"), []string{"work", "usual"}), invalidReport)
	rep("owner: work usual without d", owner, append(drop(ownerReport(), "work", "d"), []string{"work", "usual"}), rv("mining", "usual", ownerWorkers, nil, nil))
	rep("owner: d not 64 lowercase hex", owner, append(drop(ownerReport(), "d"), []string{"d", strings.ToUpper(h64a)}), invalidReport)
	rep("owner: no queue", owner, drop(ownerReport(), "queue"), invalidReport)
	rep("owner: a balance", owner, ownerReport([]string{"balance", offA, "lightning-msat", "", "1", "0", "1"}), invalidReport)
	rep("owner: a balance of an unknown unit", owner, ownerReport([]string{"balance", offA, "token", "", "1", "0", "1"}), invalidReport)
	rep("owner: found blocks", owner, ownerReport([]string{"found", "flokicoin", h64b, "matured"}),
		rv("mining", "ask", ownerWorkers, nil, []any{[]any{"flokicoin", h64b, "matured"}}))
	rep("guest: work", guest, guestReport([]string{"work", "usual"}), invalidReport)
	rep("guest: an unknown work value", guest, guestReport([]string{"work", "lease"}), invalidReport)
	rep("guest: d", guest, guestReport([]string{"d", h64a}), invalidReport)
	rep("guest: queue", guest, guestReport([]string{"queue", "0"}), invalidReport)
	// workers and per-worker tags
	rep("workers count off", owner, append(drop(ownerReport(), "workers"), []string{"workers", "3"}), invalidReport)
	rep("two workers of one name", owner, append(drop(ownerReport(), "workers"), []string{"workers", "3"}, []string{"worker", "w1", "scrypt-aux", "1", "1"}), invalidReport)
	rep("since naming a worker not listed (spoofing)", owner, ownerReport([]string{"since", "w9", "1"}), invalidReport)
	rep("shares naming a worker not listed", owner, ownerReport([]string{"shares", "w9", "1", "1", "1"}), invalidReport)
	rep("reject naming a worker not listed", owner, ownerReport([]string{"reject", "w9", "stale", "1"}), invalidReport)
	rep("diff naming a worker not listed", owner, ownerReport([]string{"diff", "w9", "12z00"}), invalidReport)
	rep("two since for one worker", owner, ownerReport([]string{"since", "w1", "2"}), invalidReport)
	rep("two shares for one worker", owner, ownerReport([]string{"shares", "w1", "1", "1", "1"}), invalidReport)
	rep("two diff for one worker", owner, ownerReport([]string{"diff", "w1", "13z00"}), invalidReport)
	rep("reject twice for one worker and reason", owner, ownerReport([]string{"reject", "w1", "low-diff", "3"}), invalidReport)
	rep("reject another reason", owner, ownerReport([]string{"reject", "w1", "stale", "3"}), ownerOK)
	rep("reject a reason outside a-z0-9-: skipped", owner, ownerReport([]string{"reject", "w1", "Low_Diff", "3"}), rv("mining", "ask", ownerWorkers, nil, nil, "reject"))
	rep("reject a count with a leading zero", owner, ownerReport([]string{"reject", "w2", "stale", "01"}), invalidReport)
	rep("shares -1", owner, ownerReport([]string{"shares", "w2", "1", "-1", "0"}), invalidReport)
	rep("shares without stale", owner, ownerReport([]string{"shares", "w2", "1", "1"}), invalidReport)
	rep("shares 2^53 - 1", owner, ownerReport([]string{"shares", "w2", "9007199254740991", "0", "0"}), ownerOK)
	rep("shares 2^53", owner, ownerReport([]string{"shares", "w2", "9007199254740992", "0", "0"}), invalidReport)
	rep("diff not a Z-bit", owner, ownerReport([]string{"diff", "w2", "twelve"}), invalidReport)
	rep("since 2^53", owner, ownerReport([]string{"since", "w2", "9007199254740992"}), invalidReport)
	// P3F11-1 (SNP-01 §Decimals): a rate at most 20 digits, an amount at most an Amount's 40, refused by length.
	rep("a rate of 20 digits, the most", owner, append(drop(ownerReport(), "rate"), []string{"rate", "scrypt-aux", nines(20)}), ownerOK)
	rep("a rate of 21 digits", owner, append(drop(ownerReport(), "rate"), []string{"rate", "scrypt-aux", digits(21)}), invalidReport)
	rep("a rate of 4400 digits", owner, append(drop(ownerReport(), "rate"), []string{"rate", "scrypt-aux", digits(longDigits)}), invalidReport)
	rep("a since of 4400 digits", owner, ownerReport([]string{"since", "w2", digits(longDigits)}), invalidReport)
	// balance
	b := func(t ...string) []string { return append([]string{"balance", offA}, t...) }
	bOf := func(offer string, t ...string) []string { return append([]string{"balance", offer}, t...) }
	bal := func(t ...any) []any { return append([]any{offA}, t...) }
	rep("balance: an unknown unit is skipped, never summed", guest, guestReport(b("chain-wei", "flokicoin", "999", "0", "999")), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance"))
	// P3R12-EXT-01: a tag skipped for an unknown unit or flag has its amounts and chain unread (SNP-01 §Decimals: a
	// value a reader ignores is never checked), only its offer.
	rep("balance: an unknown unit with amounts of 41 and 4400 digits: skipped", guest, guestReport(b("chain-wei", "flokicoin", digits(41), "0", digits(longDigits))), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance"))
	rep("balance: an unknown flag with an amount of a leading zero and 41 digits: skipped", guest, guestReport(b("chain-msat", "flokicoin", "01", "0", digits(41), "frozen")), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance"))
	// P3R13-ATT-02: chain-sat with an unknown flag too, and the parts a reader never reads of a skipped tag: an
	// <unpaid> that is not earned − paid, a chain that is no ChainId.
	skipped := rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance")
	rep("balance: chain-sat, an unknown flag, amounts of a leading zero and 41 digits: skipped", guest, guestReport(b("chain-sat", "flokicoin", "01", "0", digits(41), "frozen")), skipped)
	rep("balance: chain-sat, an unknown flag, unpaid not earned − paid: skipped", guest, guestReport(b("chain-sat", "flokicoin", "10", "4", "7", "frozen")), skipped)
	rep("balance: chain-sat, an unknown flag, a chain that is no ChainId: skipped", guest, guestReport(b("chain-sat", "Not A Chain", "10", "4", "6", "frozen")), skipped)
	rep("balance: an unknown flag skips the tag", guest, guestReport(b("chain-msat", "flokicoin", "1", "0", "1", "frozen")), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance"))
	rep("balance: lightning-msat naming a chain (units mixed)", guest, guestReport(b("lightning-msat", "flokicoin", "1", "0", "1")), invalidReport)
	rep("balance: chain-sat without a chain", guest, guestReport(b("chain-sat", "", "1", "0", "1")), invalidReport)
	rep("balance: chain-msat with a malformed ChainId", guest, guestReport(b("chain-msat", "Floki", "1", "0", "1")), invalidReport)
	rep("balance: two of one offer, unit and chain", guest, guestReport(b("chain-sat", "flokicoin", "1", "0", "1")), invalidReport)
	rep("balance: chain-sat of another chain", guest, guestReport(b("chain-sat", "dogecoin", "1", "0", "1")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-sat", "dogecoin", "1", "0", "1", []any{})), guestFound))
	rep("balance: chain-msat of the same chain as a chain-sat", guest, guestReport(b("chain-msat", "flokicoin", "7", "7", "0")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-msat", "flokicoin", "7", "7", "0", []any{})), guestFound))
	rep("balance: unpaid not earned less paid", guest, guestReport(b("chain-sat", "dogecoin", "10", "4", "5")), invalidReport)
	rep("balance: paid over earned", guest, guestReport(b("chain-sat", "dogecoin", "1", "2", "0")), invalidReport)
	rep("balance: amounts of 40 digits, the most", guest, guestReport(b("chain-sat", "dogecoin", nines(40), nines(40), "0")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-sat", "dogecoin", nines(40), nines(40), "0", []any{})), guestFound))
	rep("balance: an amount of 41 digits", guest, guestReport(b("chain-sat", "dogecoin", digits(41), digits(41), "0")), invalidReport)
	rep("balance: an amount of 4400 digits", guest, guestReport(b("chain-sat", "dogecoin", digits(longDigits), digits(longDigits), "0")), invalidReport)
	rep("balance: a negative amount", guest, guestReport(b("chain-sat", "dogecoin", "-1", "0", "-1")), invalidReport)
	rep("balance: both flags", guest, guestReport(b("chain-sat", "dogecoin", "1", "0", "1", "no-pay-address", "cap-reached")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-sat", "dogecoin", "1", "0", "1", []any{"no-pay-address", "cap-reached"})), guestFound))
	rep("balance: a flag twice", guest, guestReport(b("chain-sat", "dogecoin", "1", "0", "1", "no-pay-address", "no-pay-address")), invalidReport)
	// P3 R1 UX-05/UX-13: one balance per (offer, unit, chain), cumulative over every period of its offer; below-min
	// marks amounts carried below the guest's Pay min; held is no flag (no-pay-address replaces it)
	rep("balance: a second offer of the same unit and chain", guest, guestReport(bOf(offB, "chain-sat", "flokicoin", "30", "0", "30")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), []any{offB, "chain-sat", "flokicoin", "30", "0", "30", []any{}}), guestFound))
	rep("balance: below-min (carried to a later zap)", guest, guestReport(b("chain-sat", "dogecoin", "5", "0", "5", "below-min")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-sat", "dogecoin", "5", "0", "5", []any{"below-min"})), guestFound))
	// P3R2-UX-02: period-open marks unpaid amounts of a period not yet final (routine settlement lag).
	rep("balance: period-open (paid after the period's final part)", guest, guestReport(b("chain-sat", "dogecoin", "5", "0", "5", "period-open", "below-min")),
		rv("standby", nil, []any{"asic1"}, append(slices.Clone(guestBal), bal("chain-sat", "dogecoin", "5", "0", "5", []any{"period-open", "below-min"})), guestFound))
	rep("balance: held is not a flag: the tag is skipped", guest, guestReport(b("chain-sat", "dogecoin", "5", "0", "5", "held")),
		rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "balance"))
	rep("balance: the offer id in upper case", guest, guestReport(bOf(strings.ToUpper(offB), "chain-sat", "dogecoin", "1", "0", "1")), invalidReport)
	rep("balance: no offer id (unit first)", guest, guestReport([]string{"balance", "chain-sat", "dogecoin", "1", "0", "1"}), invalidReport)
	rep("balance: a malformed offer id with an unknown unit", guest, guestReport(bOf("af", "token", "", "1", "0", "1")), invalidReport)
	rep("balance: without unpaid", guest, guestReport(b("chain-sat", "dogecoin", "1", "0")), invalidReport)
	// found
	rep("found: an unknown state: skipped", guest, guestReport([]string{"found", "flokicoin", h64b, "confirmed"}), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "found"))
	rep("found: an uppercase state: skipped", guest, guestReport([]string{"found", "flokicoin", h64b, "ORPHANED"}), rv("standby", nil, []any{"asic1"}, guestBal, guestFound, "found"))
	rep("found: a malformed ChainId", guest, guestReport([]string{"found", "Dogecoin", h64b, "pending"}), invalidReport)
	rep("found: a hash in uppercase", guest, guestReport([]string{"found", "flokicoin", strings.ToUpper(h64b), "pending"}), invalidReport)
	rep("found: the same block twice", guest, guestReport([]string{"found", "dogecoin", h64a, "accepted"}), invalidReport)
	// P3R2-UX-03: an optional 5th element, the block's SNP-07 reason, copied by the rig: stale + not-delivered is
	// "not sent by the NSP". A well-formed code the reader does not know is kept (shown as unknown); any other value
	// is not a reason: the state alone. A reason never makes the tag or the report unknown or invalid.
	fr := func(st, reason string) []any {
		v := []any{"flokicoin", h64b, st}
		if reason != "" {
			v = append(v, reason)
		}
		return append(slices.Clone(guestFound), v)
	}
	rep("found: stale, not-delivered", guest, guestReport([]string{"found", "flokicoin", h64b, "stale", "not-delivered"}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("stale", "not-delivered")))
	rep("found: rejected, coinbase-mismatch", guest, guestReport([]string{"found", "flokicoin", h64b, "rejected", "coinbase-mismatch"}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("rejected", "coinbase-mismatch")))
	rep("found: a reason code this reader does not know: kept", guest, guestReport([]string{"found", "flokicoin", h64b, "stale", "relay-lost"}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("stale", "relay-lost")))
	rep("found: a reason that is not a code: the state alone", guest, guestReport([]string{"found", "flokicoin", h64b, "stale", "Not Delivered"}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("stale", "")))
	rep("found: an empty reason: the state alone", guest, guestReport([]string{"found", "flokicoin", h64b, "accepted", ""}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("accepted", "")))
	rep("found: an element after the reason is ignored", guest, guestReport([]string{"found", "flokicoin", h64b, "stale", "not-delivered", "later"}),
		rv("standby", nil, []any{"asic1"}, guestBal, fr("stale", "not-delivered")))
	// extension
	rep("an unknown tag", owner, ownerReport([]string{"temperature", "w1", "71"}), rv("mining", "ask", ownerWorkers, nil, nil, "temperature"))
	rep("guest: 256 workers", guest, manyWorkers(256), rv("mining", nil, names(256), nil, nil))
	rep("guest: 257 workers", guest, manyWorkers(257), invalidReport)
	rep("guest: a part claiming 257 workers across parts", guest,
		append(drop(manyWorkers(1), "workers"), []string{"workers", "257"}, []string{"part", "1", "2"}), invalidReport)
	rep("owner: 257 workers", owner, append(manyWorkers(257), []string{"work", "usual"}, []string{"queue", "0"}), rv("mining", "usual", names(257), nil, nil))
	// JS-1: created_at above 2^53 − 1 is refused (created-at-range).
	for _, scope := range []string{owner, guest} {
		tags, ok := ownerReport(), ownerOK
		if scope == guest {
			tags, ok = guestReport(), guestOK
		}
		for _, at := range []uint64{1<<53 - 1, 1 << 53} {
			ev := rigRumor(tags)
			ev.CreatedAt = at
			ev.ID = evt.ID(&ev)
			expect := ok
			if at == 1<<53 {
				expect = invalidReport
			}
			f.add("report: "+scope+"'s report created at "+strconv.FormatUint(at, 10), "report", obj{"rumor": ev, "scope": scope}, expect)
		}
	}
	snp08Legacy(f)
	snp08Requests(f)
	snp08Rig(f)
	snp08Found(f)
	return f
}

func names(n int) []any {
	out := []any{}
	for i := range n {
		out = append(out, "w"+itoa(i))
	}
	return out
}

func itoa(i int) string { return strconv.Itoa(i) }

func sha256dOf(b []byte) []byte {
	h1 := sha256.Sum256(b)
	h2 := sha256.Sum256(h1[:])
	return h2[:]
}

func manyWorkers(n int) [][]string {
	tags := [][]string{{"e", h64e}, {"state", "mining", "1"}, {"workers", itoa(n)}}
	for i := range n {
		tags = append(tags, []string{"worker", "w" + itoa(i), "scrypt-aux", "1", "1"})
	}
	return tags
}

// snp08Legacy ports the legacy file's reports: mining ask or usual becomes state mining and that work, mining
// standby state standby and work usual; mining idle becomes work idle, an unknown value now skipped (the rule
// changed: SNP-08 §Extension), so that case is valid.
func snp08Legacy(f *file) {
	var v struct {
		Reports []struct {
			Case  string
			Rumor nip01.Event
			Valid bool
		}
	}
	loadLegacy("snp08.json", &v)
	for _, c := range v.Reports {
		valid := c.Valid
		var tags [][]string
		skipped := []any{}
		var work any
		for _, t := range c.Rumor.Tags {
			if t[0] != "mining" {
				tags = append(tags, t)
				continue
			}
			state, w := "mining", t[1]
			switch t[1] {
			case "standby":
				state, w = "standby", "usual"
			case "ask", "usual":
			default:
				valid, skipped = true, append(skipped, "work")
			}
			tags = append(tags, []string{"state", state, "1730999000"}, []string{"work", w})
			if w == "ask" || w == "usual" {
				work = w
			}
		}
		ev := c.Rumor
		ev.Tags = tags
		ev.ID = evt.ID(&ev)
		expect := invalidReport
		if valid {
			var workers []any
			for _, t := range tags {
				if t[0] == "worker" {
					workers = append(workers, t[1])
				}
			}
			expect = rv("mining", work, workers, nil, nil, skipped...)
		}
		if c.Case == "mining idle" {
			c.Case = "mining idle, now work idle: an unknown value, skipped"
		}
		f.add("legacy report: "+c.Case, "report", obj{"rumor": ev, "scope": "owner"}, expect)
	}
}

func request(who uint64, at uint64, tags ...[]string) nip01.Event {
	ev := nip01.Event{PubKey: pub(who), CreatedAt: at, Kind: snp08.KindReport, Tags: tags, Content: ""}
	ev.ID = evt.ID(&ev)
	return ev
}

func snp08Requests(f *file) {
	exp := []string{"expiration", "1731003600"}
	// Who a rig takes a message from.
	owners, guests := []any{pub(aliceSK), pub(bobSK)}, []any{pub(carolSK), pub(aliceSK)}
	auth := func(name string, ev nip01.Event, from any) {
		f.add("authorize: "+name, "authorize", obj{"rumor": ev, "owners": owners, "guests": guests}, obj{"from": from})
	}
	ask := func(who uint64) nip01.Event {
		ev := nip01.Event{PubKey: pub(who), CreatedAt: created, Kind: snp08.KindAsk, Content: "",
			Tags: [][]string{{"d", h64a}, {"expiration", "1731003600"}, {"b", ""}}}
		ev.ID = evt.ID(&ev)
		return ev
	}
	auth("an owner's ask", ask(bobSK), "owner")
	auth("a guest's ask: dropped, never queued", ask(carolSK), nil)
	auth("a stranger's ask", ask(mallorySK), nil)
	auth("an owner's report request", request(bobSK, created, exp), "owner")
	auth("a key both owner and guest: owner", request(aliceSK, created, exp), "owner")
	auth("a guest's report request", request(carolSK, created, exp), "guest")
	auth("a guest's live report request", request(carolSK, created, exp, []string{"every", "60"}), "guest")
	auth("a stranger's report request (no live connection): dropped", request(mallorySK, created, exp), nil)
	auth("a guest's report (an e tag): dropped", request(carolSK, created, exp, []string{"e", h64e}), nil)
	st := nip01.Event{PubKey: pub(carolSK), CreatedAt: created, Kind: snp08.KindStatus, Tags: [][]string{{"d", h64a}}}
	st.ID = evt.ID(&st)
	auth("a guest's status: dropped", st, nil)

	// A guest's request parses like an owner's.
	rq := func(name string, ev nip01.Event, now int64, answer string) {
		f.add("report request: "+name, "report_request", obj{"rumor": ev, "now": now}, obj{"answer": answer})
	}
	rq("a guest's, once", request(carolSK, created, exp), created, "valid")
	rq("a guest's, every 60", request(carolSK, created, exp, []string{"every", "60"}), created, "valid")
	rq("a guest's, every 59", request(carolSK, created, exp, []string{"every", "59"}), created, "invalid")
	rq("a guest's, received expired", request(carolSK, created, exp), 1731003600, "expired")
	far := []string{"expiration", "9007199254740991"}
	rq("a guest's, created at 2^53 - 1", request(carolSK, 1<<53-1, far), created, "valid")
	rq("a guest's, created at 2^53", request(carolSK, 1<<53, far), created, "invalid")

	// The interval a rig answers at.
	iv := func(every int64, scope string, own, want int64) {
		f.add("interval: every "+itoa(int(every))+", "+scope+", own "+itoa(int(own)), "interval",
			obj{"every": every, "scope": scope, "own": own}, obj{"interval": want})
	}
	iv(60, "owner", 300, 60)
	iv(60, "guest", 0, 60)
	iv(60, "guest", 120, 120)
	iv(60, "guest", 300, 300)
	iv(60, "guest", 301, 300)
	iv(600, "guest", 300, 600)
	iv(120, "guest", 90, 120)

	// Held requests: replacement, intervals, expiry and the guest's 10 minutes.
	carol, alice := pub(carolSK), pub(aliceSK)
	live := request(carolSK, created, []string{"expiration", "1731009000"}, []string{"every", "60"})
	older := request(carolSK, created-1, []string{"expiration", "1731009000"})
	owner := request(aliceSK, created, []string{"expiration", "1731002000"}, []string{"every", "60"})
	newer := request(aliceSK, created+1, []string{"expiration", "1731002000"})
	add := func(ev nip01.Event, scope string, now int64) obj {
		return obj{"op": "add", "rumor": ev, "scope": scope, "now": now}
	}
	due := func(now int64, seen obj) obj { return obj{"op": "due", "now": now, "last_seen": seen} }
	t0 := int64(created)
	f.add("subscriptions: a guest's live request, capped at 300 s, ending 10 minutes after its last connection", "subscriptions",
		obj{"guest_every": 400, "steps": []any{
			add(live, "guest", t0),
			add(live, "guest", t0+1), // replayed: ignored
			add(older, "guest", t0+2),
			due(t0+299, obj{carol: t0 + 200}),
			due(t0+300, obj{carol: t0 + 290}),
			due(t0+290+599, obj{carol: t0 + 290}),
			due(t0+290+600, obj{carol: t0 + 290}),
			due(t0+1200, obj{carol: t0 + 1200}),
		}}, obj{"results": []any{true, false, false, []any{}, []any{carol}, []any{carol}, []any{}, []any{}}})
	f.add("subscriptions: an owner's live request, replaced by a newer once request, ending at its expiration", "subscriptions",
		obj{"guest_every": 0, "steps": []any{
			add(owner, "owner", t0),
			due(t0+60, obj{}),
			due(t0+500, obj{}),
			add(newer, "owner", t0+501),
			due(t0+540, obj{}),
			add(owner, "owner", t0+600),
			due(t0+2000, obj{}),
		}}, obj{"results": []any{true, []any{alice}, []any{alice}, true, []any{}, false, []any{}}})
}

func snp08Rig(f *file) {
	carol, mallory, alice, bob := pub(carolSK), pub(mallorySK), pub(aliceSK), pub(bobSK)
	w := func(id, name, alg, rate string, extra obj) obj {
		o := obj{"identity": id, "name": name, "algorithm": alg, "rate": rate, "last_share": 1731000100}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	rig := obj{
		"state": "mining", "since": 1731000000, "work": "ask", "ask_owner": alice, "ask_d": h64a, "queue": 2,
		"workers": []any{
			w(carol, "carol/asic1", "scrypt-aux", "100", obj{"since": 1731000000, "shares": []any{10, 1, 2}, "reject": []any{[]any{"low-diff", 1}}, "diff": "12z00"}),
			w(mallory, "mallory/asic1", "scrypt-aux", "200", nil),
			w(carol, "carol/asic2", "scrypt-aux", "50", nil),
			w("", "cpu", "scrypt-aux", "7", nil),
			w(carol, "carol/gpu", "sha256d-aux", "9", nil),
		},
		"balances": obj{
			carol:   []any{[]any{offA, "lightning-msat", "", "10", "4", "6", "no-pay-address"}},
			mallory: []any{[]any{offA, "chain-sat", "dogecoin", "99", "0", "99"}},
		},
		"found": []any{
			obj{"identities": []any{carol}, "chain": "dogecoin", "hash": strings.Repeat("1", 64), "state": "pending"},
			obj{"identities": []any{mallory}, "chain": "flokicoin", "hash": strings.Repeat("2", 64), "state": "accepted"},
			obj{"identities": []any{mallory}, "chain": "flokicoin", "hash": strings.Repeat("3", 64), "state": "stale", "reason": "not-delivered"},
		},
	}
	carolTags := []any{
		[]any{"e", h64e}, []any{"state", "mining", "1731000000"},
		[]any{"rate", "scrypt-aux", "150"}, []any{"rate", "sha256d-aux", "9"}, []any{"workers", "3"},
		[]any{"balance", offA, "lightning-msat", "", "10", "4", "6", "no-pay-address"},
		[]any{"worker", "carol/asic1", "scrypt-aux", "100", "1731000100"}, []any{"since", "carol/asic1", "1731000000"},
		[]any{"shares", "carol/asic1", "10", "1", "2"}, []any{"reject", "carol/asic1", "low-diff", "1"}, []any{"diff", "carol/asic1", "12z00"},
		[]any{"worker", "carol/asic2", "scrypt-aux", "50", "1731000100"},
		[]any{"worker", "carol/gpu", "sha256d-aux", "9", "1731000100"},
		[]any{"found", "dogecoin", strings.Repeat("1", 64), "pending"},
	}
	rr := func(name, requester, scope string, view obj, tags []any) {
		f.add("rig report: "+name, "rig_report", obj{"rig": view, "requester": requester, "scope": scope, "e": h64e}, obj{"tags": tags})
	}
	rr("a guest sees only its own workers, balances and blocks", carol, "guest", rig, carolTags)
	rr("another guest asking sees none of the first guest's", mallory, "guest", rig, []any{
		[]any{"e", h64e}, []any{"state", "mining", "1731000000"}, []any{"rate", "scrypt-aux", "200"}, []any{"workers", "1"},
		[]any{"balance", offA, "chain-sat", "dogecoin", "99", "0", "99"},
		[]any{"worker", "mallory/asic1", "scrypt-aux", "200", "1731000100"},
		[]any{"found", "flokicoin", strings.Repeat("2", 64), "accepted"},
		[]any{"found", "flokicoin", strings.Repeat("3", 64), "stale", "not-delivered"},
	})
	// P3R2-UX-01: balances are issuer-wide per offer: a second rig of the offer, with other workers, reports the
	// guest the same balance (its work and pay at every rig of the offer).
	rigB := obj{"state": "mining", "since": 1731000000, "work": "usual", "queue": 0,
		"workers":  []any{w(carol, "carol/b1", "scrypt-aux", "70", nil)},
		"balances": obj{carol: []any{[]any{offA, "lightning-msat", "", "10", "4", "6", "no-pay-address"}}},
		"found":    []any{}}
	rr("a second rig of the offer reports the guest's issuer-wide balance the same", carol, "guest", rigB, []any{
		[]any{"e", h64e}, []any{"state", "mining", "1731000000"}, []any{"rate", "scrypt-aux", "70"}, []any{"workers", "1"},
		[]any{"balance", offA, "lightning-msat", "", "10", "4", "6", "no-pay-address"},
		[]any{"worker", "carol/b1", "scrypt-aux", "70", "1731000100"},
	})
	rr("a key with no workers sees nobody's", pub(issuerSK), "guest", rig, []any{
		[]any{"e", h64e}, []any{"state", "mining", "1731000000"}, []any{"workers", "0"}})
	ownerTail := []any{
		[]any{"rate", "scrypt-aux", "357"}, []any{"rate", "sha256d-aux", "9"}, []any{"workers", "5"},
		[]any{"worker", "carol/asic1", "scrypt-aux", "100", "1731000100"}, []any{"since", "carol/asic1", "1731000000"},
		[]any{"shares", "carol/asic1", "10", "1", "2"}, []any{"reject", "carol/asic1", "low-diff", "1"}, []any{"diff", "carol/asic1", "12z00"},
		[]any{"worker", "mallory/asic1", "scrypt-aux", "200", "1731000100"},
		[]any{"worker", "carol/asic2", "scrypt-aux", "50", "1731000100"},
		[]any{"worker", "cpu", "scrypt-aux", "7", "1731000100"},
		[]any{"worker", "carol/gpu", "sha256d-aux", "9", "1731000100"},
		[]any{"found", "dogecoin", strings.Repeat("1", 64), "pending"},
		[]any{"found", "flokicoin", strings.Repeat("2", 64), "accepted"},
		[]any{"found", "flokicoin", strings.Repeat("3", 64), "stale", "not-delivered"},
	}
	rr("the owner running the ask sees everything and its d", alice, "owner", rig,
		append([]any{[]any{"e", h64e}, []any{"state", "mining", "1731000000"}, []any{"work", "ask"}, []any{"d", h64a}, []any{"queue", "2"}}, ownerTail...))
	rr("another owner sees everything but no d", bob, "owner", rig,
		append([]any{[]any{"e", h64e}, []any{"state", "mining", "1731000000"}, []any{"work", "ask"}, []any{"queue", "2"}}, ownerTail...))
	standby := obj{"state": "standby", "since": 1731000500, "work": "usual", "queue": 0, "workers": []any{}, "balances": obj{}, "found": []any{}}
	rr("standby on usual work, no workers", bob, "owner", standby, []any{
		[]any{"e", h64e}, []any{"state", "standby", "1731000500"}, []any{"work", "usual"}, []any{"queue", "0"}, []any{"workers", "0"}})
	many := obj{"state": "mining", "since": 1, "work": "usual", "queue": 0, "balances": obj{}, "found": []any{}}
	var ws []any
	tags := []any{[]any{"e", h64e}, []any{"state", "mining", "1"}, []any{"rate", "scrypt-aux", "256"}, []any{"workers", "256"}}
	for i := range 300 {
		ws = append(ws, obj{"identity": carol, "name": "w" + itoa(i), "algorithm": "scrypt-aux", "rate": "1", "last_share": 1})
		if i < 256 {
			tags = append(tags, []any{"worker", "w" + itoa(i), "scrypt-aux", "1", "1"})
		}
	}
	many["workers"] = ws
	rr("a guest with 300 workers: its first 256", carol, "guest", many, tags)

	// Splitting (P3.7c-JS-1): every part at most max_bytes; a worker or block that fits in no part alone is refused
	// wherever it stands.
	long := func(c byte) string { return strings.Repeat(string(c), 300) }
	big := strings.Repeat("z", 1000)
	split := func(name string, workers []string, found []string, maxBytes int, expect obj) {
		var ws, fs []any
		for _, n := range workers {
			ws = append(ws, obj{"identity": carol, "name": n, "algorithm": "scrypt-aux", "rate": "1", "last_share": 1})
		}
		for _, h := range found {
			fs = append(fs, obj{"identities": []any{carol}, "chain": "dogecoin", "hash": h, "state": "pending"})
		}
		if fs == nil {
			fs = []any{}
		}
		view := obj{"state": "mining", "since": 1, "work": "usual", "queue": 0, "workers": ws, "balances": obj{}, "found": fs}
		f.add("report split: "+name, "report_split", obj{"rig": view, "requester": bob, "scope": "owner", "e": h64e, "max_bytes": maxBytes}, expect)
	}
	three := []string{long('a'), long('b'), long('c')}
	split("no limit: one part", three, nil, 0, obj{"error": nil, "parts": []any{[]any{long('a'), long('b'), long('c')}}})
	split("one 300-byte worker per 900-byte part", three, nil, 900, obj{"error": nil, "parts": []any{[]any{long('a')}, []any{long('b')}, []any{long('c')}}})
	split("workers and a block packed together", []string{"w1", "w2"}, []string{h64b}, 900, obj{"error": nil, "parts": []any{[]any{"w1", "w2", h64b}}})
	split("the first worker alone over the limit: refused", []string{big, "w1", "w2"}, nil, 900, obj{"error": "report-item-size", "parts": nil})
	split("a later worker alone over the limit: refused", []string{"w1", "w2", big}, nil, 900, obj{"error": "report-item-size", "parts": nil})
	split("a middle worker alone over the limit, after a full part: refused", []string{long('a'), big, "w2"}, nil, 900, obj{"error": "report-item-size", "parts": nil})
}

func snp08Found(f *file) {
	reg := types.Default()
	look := func(id types.ChainID) types.Chain {
		c, ok := reg.Lookup(id)
		if !ok {
			panic(id)
		}
		return c
	}
	floki, doge, lit := look(types.FlokicoinRegtest), look(types.DogecoinRegtest), look(types.LitecoinRegtest)
	fe := func(name string, fd snp08.Found, key uint64, edit func(ev *nip01.Event), code any) {
		ev, err := fd.Sign(sk(key))
		must(err)
		if edit != nil {
			edit(&ev)
		}
		f.add("found: "+name, "found", obj{"event": ev}, obj{"valid": code == nil, "error": code})
	}
	parent := func(h snp02.Header) snp08.Found {
		return snp08.Found{CreatedAt: created, Chain: floki.ID, Block: foundtest.BlockHash(h[:]), Header: append([]byte{}, h[:]...)}
	}
	good := foundtest.ParentHeader(&floki, foundtest.RegtestBits, 0x10, true)
	fe("a parent chain's block (flokicoin-regtest)", parent(good), rigSK, nil, nil)
	fe("the same signed by another key under the rig's pubkey", parent(good), mallorySK, func(ev *nip01.Event) { ev.PubKey = pub(rigSK) }, "signature")
	fe("a tag changed after signing", parent(good), rigSK, func(ev *nip01.Event) { ev.Tags[0] = []string{"c", "flokicoin"} }, "signature")
	// P3F11-2 (P3R11-ATT-02, AUD-01): sig is outside the id, so anyone can re-case a real found event; SNP-01 reads
	// only 128 lowercase hex, so the copy is no event.
	fe("the rig's event with its sig in upper case", parent(good), rigSK, func(ev *nip01.Event) {
		up := strings.ToUpper(ev.Sig)
		if up == ev.Sig {
			panic("p3gen: a found sig without a letter")
		}
		ev.Sig = up
	}, "signature")
	wrong := parent(good)
	wrong.Block = h64b
	fe("block not the header's hash", wrong, rigSK, nil, "hash")
	raw, _ := hex.DecodeString(parent(good).Block)
	slices.Reverse(raw)
	wrong = parent(good)
	wrong.Block = hex.EncodeToString(raw)
	fe("block in raw byte order, not the chain's display order", wrong, rigSK, nil, "hash")
	wrong = parent(good)
	wrong.Header = wrong.Header[:79]
	fe("a header of 79 bytes", wrong, rigSK, nil, "hash")
	miss := foundtest.MineFails(floki.Algorithm, foundtest.ParentHeader(&floki, foundtest.RegtestBits, 0x11, false), foundtest.RegtestBits)
	fe("work that misses its own bits", parent(miss), rigSK, nil, "work")
	hard := foundtest.ParentHeader(&floki, foundtest.HardBits, 0x12, false)
	fe("hard bits, unmined", parent(hard), rigSK, nil, "work")
	flagged := good
	flagged.SetVersion(flagged.Version() | int32(floki.AuxPoWFlag))
	flagged = foundtest.Mine(floki.Algorithm, flagged, foundtest.RegtestBits)
	fe("the AuxPoW flag set, no auxpow", parent(flagged), rigSK, nil, "auxpow")
	unknown := parent(good)
	unknown.Chain = "unknowncoin"
	fe("a chain not in the registry", unknown, rigSK, nil, "chain")
	unknown.Chain = types.ZChain
	fe("the z-chain (its blocks are notes)", unknown, rigSK, nil, "chain")
	fe("a malformed c", parent(good), rigSK, func(ev *nip01.Event) { ev.Tags[0] = []string{"c", "Floki"}; resign(ev) }, "malformed")
	fe("two header tags", parent(good), rigSK, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, ev.Tags[2]); resign(ev) }, "malformed")
	atBound := parent(good)
	atBound.CreatedAt = 1<<53 - 1
	fe("created at 2^53 - 1", atBound, rigSK, nil, nil)
	atBound.CreatedAt = 1 << 53
	fe("created at 2^53", atBound, rigSK, nil, "created-at-range")
	fe("an unknown tag: ignored", parent(good), rigSK, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"alt", "x"}); resign(ev) }, nil)

	auxFound := func(a foundtest.Aux, chain types.ChainID) snp08.Found {
		return snp08.Found{CreatedAt: created, Chain: chain, Block: foundtest.BlockHash(a.Header[:]), Header: append([]byte{}, a.Header[:]...), AuxPoW: a.Proof()}
	}
	aux := func(edit func(a *foundtest.Aux)) snp08.Found {
		a, err := foundtest.AuxBlock(&doge, 0x20, foundtest.AuxOptions{ParentChain: &floki})
		must(err)
		if edit != nil {
			edit(&a)
		}
		return auxFound(a, doge.ID)
	}
	relink := func(a *foundtest.Aux) {
		var cbid [32]byte
		h := sha256dOf(a.Coinbase)
		copy(cbid[:], h)
		root := a.CoinbaseBranch.Root(cbid, 0)
		copy(a.Parent[36:68], root[:])
		a.Remine(doge.Algorithm)
	}
	commitment := func(a *foundtest.Aux) []byte {
		s, err := snp02.CoinbaseScript(a.Coinbase)
		must(err)
		return append([]byte{}, s[2:]...)
	}
	fe("an aux chain's block (dogecoin-regtest under flokicoin-regtest)", aux(nil), rigSK, nil, nil)
	fe("aux: coinbase index 1", aux(func(a *foundtest.Aux) { a.CoinbaseIndex = 1 }), rigSK, nil, "auxpow")
	fe("aux: coinbase branch off the parent's merkle root", aux(func(a *foundtest.Aux) { a.CoinbaseBranch = snp02.NewBranch([32]byte{9}) }), rigSK, nil, "auxpow")
	fe("aux: a coinbase without the commitment", aux(func(a *foundtest.Aux) { a.Coinbase = foundtest.Coinbase([]byte("none")); relink(a) }), rigSK, nil, "auxpow")
	fe("aux: the marker twice", aux(func(a *foundtest.Aux) {
		a.Coinbase = foundtest.Coinbase(append(commitment(a), snp02.Marker[:]...))
		relink(a)
	}), rigSK, nil, "auxpow")
	fe("aux: another tree size committed", aux(func(a *foundtest.Aux) {
		c := commitment(a)
		binary.LittleEndian.PutUint32(c[36:], binary.LittleEndian.Uint32(c[36:])*2)
		a.Coinbase = foundtest.Coinbase(c)
		relink(a)
	}), rigSK, nil, "auxpow")
	fe("aux: another merkle nonce committed (not the chain's slot)", aux(func(a *foundtest.Aux) {
		c := commitment(a)
		for n := uint32(1); ; n++ {
			if snp02.SlotOf(doge.AuxChainID, n, a.AuxBranch.Len()) != a.AuxIndex {
				binary.LittleEndian.PutUint32(c[40:], n)
				break
			}
		}
		a.Coinbase = foundtest.Coinbase(c)
		relink(a)
	}), rigSK, nil, "auxpow")
	fe("aux: an aux branch hash changed", aux(func(a *foundtest.Aux) {
		a.AuxBranch = append(snp02.Branch{}, a.AuxBranch...)
		a.AuxBranch[0] ^= 1
	}), rigSK, nil, "auxpow")
	fe("aux: the slot flipped", aux(func(a *foundtest.Aux) { a.AuxIndex ^= 1 }), rigSK, nil, "auxpow")
	other := aux(nil)
	h := snp02.Header(other.Header)
	h.SetNonce(h.Nonce() + 1)
	other.Header, other.Block = h[:], foundtest.BlockHash(h[:])
	fe("aux: another block's header with this proof", other, rigSK, nil, "auxpow")
	fe("aux: the header without the AuxPoW flag", aux(func(a *foundtest.Aux) {
		a.Header.SetVersion(a.Header.Version() &^ int32(doge.AuxPoWFlag))
	}), rigSK, nil, "auxpow")
	fe("aux: the header with another chain's id", aux(func(a *foundtest.Aux) { a.Header.SetVersion(int32(4 | doge.AuxPoWFlag | 0x21<<16)) }), rigSK, nil, "auxpow")
	fe("aux: the parent carrying the aux chain's own id", aux(func(a *foundtest.Aux) {
		a.Parent.SetVersion(int32(4 | doge.VersionField()))
		a.Remine(doge.Algorithm)
	}), rigSK, nil, "auxpow")
	trunc := aux(nil)
	trunc.AuxPoW = trunc.AuxPoW[:len(trunc.AuxPoW)-1]
	fe("aux: a truncated proof", trunc, rigSK, nil, "auxpow")
	trail := aux(nil)
	trail.AuxPoW = append(trail.AuxPoW, 0)
	fe("aux: a trailing byte", trail, rigSK, nil, "auxpow")
	fe("aux: the parent's work misses the aux bits", aux(func(a *foundtest.Aux) {
		a.Parent = foundtest.MineFails(doge.Algorithm, a.Parent, foundtest.RegtestBits)
	}), rigSK, nil, "work")
	sized := func(n int) snp08.Found {
		a, err := foundtest.AuxBlock(&doge, 0x20, foundtest.AuxOptions{ParentChain: &floki, ProofSize: n})
		must(err)
		return auxFound(a, doge.ID)
	}
	fe("aux: a proof of 65535 bytes, the cap", sized(snp08.MaxAuxPoW), rigSK, nil, nil)
	fe("aux: a proof of 65536 bytes, past the cap", sized(snp08.MaxAuxPoW+1), rigSK, nil, "auxpow-size")
	onLit := aux(nil)
	onLit.Chain = lit.ID
	fe("an auxpow on a parent-only chain (litecoin-regtest)", onLit, rigSK, nil, "auxpow")
}

// resign re-signs a found event edited after signing, by the rig.
func resign(ev *nip01.Event) {
	ev.ID, ev.Sig = "", ""
	must(ev.Sign(sk(rigSK)))
}
