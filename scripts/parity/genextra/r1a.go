package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

const (
	two53 = "9007199254740992"
	max53 = "9007199254740991"
	two63 = "9223372036854775808"
	two64 = "18446744073709551616"
	digit = "99999999999999999999"  // 20 digits: an amount's bound (SNP-01 §Decimals, P3F11-1)
	d21   = "100000000000000000000" // 21 digits: one past it
)

// long is a decimal of 4400 digits, past CPython's 4300-digit int() limit: every SDK refuses it by its length
// (SNP-01 §Decimals, P3F11-1).
var long = "1" + strings.Repeat("0", 4399)

// r1a adds the cases of review round R1 part A: the number rules, duplicate g, closes, priority, b, every, receipt
// malformations and caller proofs, where the SDKs once disagreed.
func r1a(add func(string, string, obj), prov func(...[]string) nip01.Event, _ func(string) nip01.Event, provAnn nip01.Event,
	orderOf func(func([][]string) [][]string) nip01.Event, set func(string, ...string) func([][]string) [][]string,
	owner string, alice [32]byte) {
	// SNP-03: max and horizon count, amounts do not; one g per algorithm.
	for _, c := range []struct {
		name string
		tags [][]string
	}{
		{"max 2^53 - 1", [][]string{{"max", max53}}},
		{"max 2^53", [][]string{{"max", two53}}},
		{"max 2^64", [][]string{{"max", two64}}},
		{"max -0", [][]string{{"max", "-0"}}},
		{"two g tags for sha256d", [][]string{{"max", "10"}, {"g", "sha256d", "20z00"}}},
		{"horizon 1", [][]string{{"max", "10"}, {"horizon", "1"}}},
		{"horizon 0", [][]string{{"max", "10"}, {"horizon", "0"}}},
		{"horizon 2^53", [][]string{{"max", "10"}, {"horizon", two53}}},
		{"horizon 2^64", [][]string{{"max", "10"}, {"horizon", two64}}},
		{"two horizon tags", [][]string{{"max", "10"}, {"horizon", "60"}, {"horizon", "60"}}},
		{"price amount of 20 digits", [][]string{{"max", "10"}, {"price", digit, "msat", "sha256d", "16z00"}}},
		{"price amount of 21 digits", [][]string{{"max", "10"}, {"price", d21, "msat", "sha256d", "16z00"}}},
		{"price amount of 4400 digits", [][]string{{"max", "10"}, {"price", long, "msat", "sha256d", "16z00"}}},
		{"max of 4400 digits", [][]string{{"max", long}}},
		{"price amount with a leading zero", [][]string{{"max", "10"}, {"price", "01", "sat", "sha256d", "16z00"}}},
		{"price amount -0", [][]string{{"max", "10"}, {"price", "-0", "sat", "sha256d", "16z00"}}},
	} {
		add("provider "+c.name, "provider", obj{"event": prov(c.tags...)})
	}
	for _, ppm := range []string{"0", "1", "010", "-0", two64} {
		add("NSP ppm "+ppm, "nsp", obj{"event": nspAnnouncement(0x5E4, ppm)})
	}
	for _, m := range []string{digit, "01", "-0"} {
		add("Pay with a min tag "+m+" (no rule: ignored, N2SF-1)", "pay", obj{"event": signed(31726, 0xA11CE, [][]string{{"d", "lightning"}, {"pay", "lightning", "alice@ln.example"}, {"min", m, "sat"}}, "")})
	}
	// SNP-06: the provider's horizon (default one day) and at most 8 relays.
	short := prov([]string{"max", "100"}, []string{"horizon", "600"}, []string{"price", "1", "sat", "sha256d", "16z00"})
	relays := func(n int) func([][]string) [][]string {
		return func(t [][]string) [][]string {
			for i := 0; i < n; i++ {
				t = append(t, []string{"relay", fmt.Sprintf("wss://r%d.example", i)})
			}
			return t
		}
	}
	for _, c := range []struct {
		name string
		ann  nip01.Event
		edit func([][]string) [][]string
	}{
		{"expiring a day ahead, the default horizon", provAnn, set("expiration", "1731086400")},
		{"expiring a second past the default horizon: over-limit", provAnn, set("expiration", "1731086401")},
		{"expiring at 2^53 - 1: over-limit", provAnn, set("expiration", max53)},
		{"horizon 600, expiring 600 s ahead", short, set("expiration", "1731000600")},
		{"horizon 600, expiring 601 s ahead: over-limit", short, set("expiration", "1731000601")},
		{"8 relays", provAnn, relays(8)},
		{"9 relays: invalid-relays", provAnn, relays(9)},
		{"9 relays and past the horizon: invalid-relays first", provAnn, func(t [][]string) [][]string { return set("expiration", "1731086401")(relays(9)(t)) }},
	} {
		r := orderOf(c.edit)
		r.Tags = fixA(r.Tags, c.ann)
		r.ID = evt.ID(&r)
		add("order: "+c.name, "order_decision", obj{"rumor": r, "announcement": c.ann, "now": 1731000000})
	}

	// SNP-04: closes counts seconds, reward is an amount.
	offer := func(extra ...[]string) nip01.Event {
		return signed(1726, 0x155E, append([][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", "1000", "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}, extra...), "count words")
	}
	for _, c := range []struct {
		name string
		ev   nip01.Event
	}{
		{"as built", offer()},
		{"closes 2^53 - 1", offer([]string{"closes", max53})},
		{"closes 2^53", offer([]string{"closes", two53})},
		{"closes 2^64", offer([]string{"closes", two64})},
		{"closes -0", offer([]string{"closes", "-0"})},
		{"closes with a leading zero", offer([]string{"closes", "01731003600"})},
		{"reward of 21 digits", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", d21, "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}, "")},
		{"reward of 4400 digits", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", long, "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}, "")},
		{"closes of 4400 digits", offer([]string{"closes", long})},
		{"reward of 20 digits", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", digit, "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}, "")},
		{"reward -0", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", "-0", "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}, "")},
		{"reward without pricing", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"reward", "1000", "sat"}, {"relay", "wss://relay.example"}}, "")},
		{"per_note at its bounds", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "per_note", "1", digit, "3600"}, {"method", "lightning"}, {"stratum", "stratum+tcp://pool.example.com:3333", pub(0x919)}, {"relay", "wss://relay.example"}}, "")},
		{"per_note period 3599", signed(1726, 0x155E, [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "per_note", "1", "1", "3599"}, {"method", "lightning"}, {"stratum", "stratum+tcp://pool.example.com:3333", pub(0x919)}, {"relay", "wss://relay.example"}}, "")},
	} {
		add("offer "+c.name, "offer", obj{"event": c.ev})
	}

	// SNP-05: one receipt per Malformed rule.
	of := offer()
	ofCloses := offer([]string{"closes", "1731003600"})
	key := "sha256d:" + strings.Repeat("ab", 32)
	minH := strings.Repeat("ab", 32)
	base := func(o nip01.Event) [][]string {
		return [][]string{{"e", o.ID}, {"reward", "1000", "sat"}, {"pay", owner, "1000", "256", minH}, {"n", key}}
	}
	receipt := func(content string, secret uint64, tags [][]string) nip01.Event {
		ev := nip01.Event{Kind: 1727, CreatedAt: 1731003600, Tags: tags, Content: content}
		if err := ev.Sign(sk(secret)); err != nil {
			panic(err)
		}
		return ev
	}
	with := func(o nip01.Event, edit func([][]string) [][]string) [][]string { return edit(base(o)) }
	add2 := func(t ...[]string) func([][]string) [][]string {
		return func(ts [][]string) [][]string { return append(ts, t...) }
	}
	swap := func(name string, v ...string) func([][]string) [][]string {
		return func(ts [][]string) [][]string {
			out := [][]string{}
			for _, t := range ts {
				if t[0] == name {
					t = append([]string{name}, v...)
				}
				out = append(out, t)
			}
			return out
		}
	}
	for _, c := range []struct {
		name  string
		offer nip01.Event
		ev    nip01.Event
	}{
		{"in form", of, receipt("", 0x155E, base(of))},
		{"content not empty", of, receipt("x", 0x155E, base(of))},
		{"signed by another key", of, receipt("", 0xBAD, base(of))},
		{"two e tags", of, receipt("", 0x155E, with(of, add2([]string{"e", of.ID})))},
		{"reward with a leading zero", of, receipt("", 0x155E, with(of, swap("reward", "01000", "sat")))},
		{"reward -0", of, receipt("", 0x155E, with(of, swap("reward", "-0", "sat")))},
		{"a pay weight of 0", of, receipt("", 0x155E, with(of, swap("pay", owner, "1000", "0", minH)))},
		{"a pay amount with a leading zero", of, receipt("", 0x155E, with(of, swap("pay", owner, "01000", "256", minH)))},
		{"a pay identity off the curve", of, receipt("", 0x155E, with(of, swap("pay", strings.Repeat("00", 32), "1000", "256", minH)))},
		{"two pays for one identity", of, receipt("", 0x155E, with(of, add2([]string{"pay", owner, "0", "1", strings.Repeat("cd", 32)})))},
		{"an n key in upper case", of, receipt("", 0x155E, with(of, swap("n", strings.ToUpper(key))))},
		{"an n key without its algorithm", of, receipt("", 0x155E, with(of, swap("n", minH)))},
		{"no n", of, receipt("", 0x155E, base(of)[:3])},
		{"closed 2^53 - 1", of, receipt("", 0x155E, with(of, add2([]string{"closed", max53})))},
		{"closed 2^53", of, receipt("", 0x155E, with(of, add2([]string{"closed", two53})))},
		{"closed 2^64", of, receipt("", 0x155E, with(of, add2([]string{"closed", two64})))},
		{"closed while the offer has closes", ofCloses, receipt("", 0x155E, with(ofCloses, add2([]string{"closed", "1731000000"})))},
		{"an unlisted tag", of, receipt("", 0x155E, with(of, add2([]string{"t", "x"})))},
	} {
		add("receipt "+c.name, "receipt", obj{"receipt": c.ev, "offer": c.offer})
	}

	// SNP-08: priority and b in an ask; every in a report request; the numbers of a report.
	ask := func(extra ...[]string) nip01.Event {
		tags := [][]string{{"d", strings.Repeat("f", 64)}, {"expiration", "2000"}}
		return nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: 1000, Tags: append(tags, extra...)}
	}
	bind := []string{"b", strings.Repeat("cd", 32)}
	for _, c := range []struct {
		name string
		ev   nip01.Event
	}{
		{"priority 0", ask(bind, []string{"priority", "0"})},
		{"priority 2^53 - 1", ask(bind, []string{"priority", max53})},
		{"priority 2^53", ask(bind, []string{"priority", two53})},
		{"priority 2^63", ask(bind, []string{"priority", two63})},
		{"priority -1", ask(bind, []string{"priority", "-1"})},
		{"priority -0", ask(bind, []string{"priority", "-0"})},
		{"priority 05", ask(bind, []string{"priority", "05"})},
		{"b empty", ask([]string{"b", ""})},
		{"b of 65535 bytes", ask([]string{"b", strings.Repeat("ab", 65535)})},
		{"b of 65536 bytes", ask([]string{"b", strings.Repeat("ab", 65536)})},
	} {
		add("ask "+c.name, "ask", obj{"rumor": c.ev})
	}
	for _, every := range []string{"60", "59", max53, two53, two63, "060", "-0"} {
		add("report request every "+every, "report_request", obj{"rumor": nip01.Event{Kind: 1730, PubKey: owner, CreatedAt: 1000,
			Tags: [][]string{{"expiration", "2000"}, {"every", every}}}})
	}
	report := func(workers, queue, rate, last string, part ...string) nip01.Event {
		tags := [][]string{{"e", strings.Repeat("e", 64)}, {"state", "mining", "999"}, {"work", "usual"},
			{"rate", "scrypt-aux", rate}, {"workers", workers}, {"queue", queue}, {"worker", "w1", "scrypt-aux", rate, last}}
		if len(part) > 0 {
			tags = append(tags, append([]string{"part"}, part...))
		}
		return nip01.Event{Kind: 1730, PubKey: owner, CreatedAt: 1000, Tags: tags}
	}
	for _, c := range []struct {
		name string
		ev   nip01.Event
	}{
		{"as built", report("1", "0", "1000", "999")},
		{"a rate of 20 digits", report("1", "0", digit, "999")},
		{"a rate of 21 digits", report("1", "0", d21, "999")},
		{"a rate of 4400 digits", report("1", "0", long, "999")},
		{"queue of 4400 digits", report("1", long, "1000", "999")},
		{"queue 2^53 - 1", report("1", max53, "1000", "999")},
		{"queue 2^53", report("1", two53, "1000", "999")},
		{"queue 2^63", report("1", two63, "1000", "999")},
		{"a last share at 2^53", report("1", "0", "1000", two53)},
		{"workers 2^53", report(two53, "0", "1000", "999")},
		{"workers 3 in part 1 of 2", report("3", "0", "1000", "999", "1", "2")},
		{"part 1 of 2^53", report("3", "0", "1000", "999", "1", two53)},
		{"part 1 of 2^21", report("3", "0", "1000", "999", "1", "2097152")},
	} {
		add("report "+c.name, "report", obj{"rumor": c.ev})
	}

	// SNP-09 §Caller proof: one identity, signed by it, u, method, time, exactly one sharenote, payload with a body.
	recs := [][]byte{mine(alice, "1z00", []byte("keyed")), mine(alice, "1z00", []byte("keyed2"))}
	bob := identity(0xB0B)
	bobRec := mine(bob, "1z00", []byte("keyed"))
	notes := func(rs ...[]byte) []string {
		out := []string{}
		for _, r := range rs {
			out = append(out, hex.EncodeToString(r))
		}
		return out
	}
	sum := func(rs ...[]byte) string {
		h := sha256.New()
		for _, r := range rs {
			h.Write(r)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	const origin, target, at = "https://api.example", "/v1/run?q=1", 1731000000
	body := []byte(`{"q":1}`)
	payload := fmt.Sprintf("%x", sha256.Sum256(body))
	auth := func(secret uint64, created int64, tags ...[]string) string {
		ev := nip01.Event{Kind: 27235, CreatedAt: uint64(created), Tags: tags, Content: ""}
		if err := ev.Sign(sk(secret)); err != nil {
			panic(err)
		}
		b, err := json.Marshal(ev)
		if err != nil {
			panic(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	u := []string{"u", origin + target}
	for _, c := range []struct {
		name   string
		notes  []string
		auth   string
		method string
		body   any
		now    int64
	}{
		{"valid, no body", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"valid, two notes in header order", notes(recs...), auth(0xA11CE, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs...)}), "GET", nil, at},
		{"two notes, the sharenote in the other order", notes(recs...), auth(0xA11CE, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[1], recs[0])}), "GET", nil, at},
		{"valid, with a body and its payload", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "POST"}, []string{"sharenote", sum(recs[0])}, []string{"payload", payload}), "POST", hex.EncodeToString(body), at},
		{"a body without payload", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "POST"}, []string{"sharenote", sum(recs[0])}), "POST", hex.EncodeToString(body), at},
		{"two sharenote tags, both right", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"no sharenote tag", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "GET"}), "GET", nil, at},
		{"signed by another key", notes(recs[0]), auth(0xB0B, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"notes of two identities", notes(recs[0], bobRec), auth(0xA11CE, at, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0], bobRec)}), "GET", nil, at},
		{"u for another target", notes(recs[0]), auth(0xA11CE, at, []string{"u", origin + "/v1/other"}, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"another method", notes(recs[0]), auth(0xA11CE, at, u, []string{"method", "POST"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"created 120 s before", notes(recs[0]), auth(0xA11CE, at-120, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"created 120 s after", notes(recs[0]), auth(0xA11CE, at+120, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"created 30 s before", notes(recs[0]), auth(0xA11CE, at-30, u, []string{"method", "GET"}, []string{"sharenote", sum(recs[0])}), "GET", nil, at},
		{"not base64", notes(recs[0]), "%%%", "GET", nil, at},
		{"empty", notes(recs[0]), "", "GET", nil, at},
	} {
		add("caller proof: "+c.name, "caller_proof", obj{"notes": c.notes, "auth": c.auth, "origin": origin, "target": target,
			"method": c.method, "body": c.body, "now": c.now})
	}
}

// fixA points an order's a and e tags at ann.
func fixA(tags [][]string, ann nip01.Event) [][]string {
	d, _ := evt.Value(&ann, "d")
	out := [][]string{}
	for _, t := range tags {
		switch t[0] {
		case "a":
			t = []string{"a", fmt.Sprintf("31724:%s:%s", ann.PubKey, d)}
		case "e":
			t = []string{"e", ann.ID}
		}
		out = append(out, t)
	}
	return out
}
