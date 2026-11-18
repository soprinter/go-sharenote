package main

import (
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// eventReadCases: how every SDK reads an event's JSON text (SNP-01 §Reading an event, P3 R2 PAR-01, ATT-03, PAR-02).
// Each case is an event_json text and the outcome a reader computes: "malformed" (any rule broken), "created-at-range"
// (well formed, created_at above 2^53 − 1: no id is computed), or "ok" with the id it computes, the content it reads
// and whether the event verifies. The texts are the mutations the R2 review found SDKs reading differently: keys in
// another case or twice (one text signing two contents), numbers with a fraction, exponent, sign or leading zero,
// kinds out of range, empty tags, tags null or missing, upper-case hex, created_at at and past 2^53 and 2^64.
// Expectations are stated by hand from the rule; the SDKs compute them.
func eventReadCases(f *file) {
	pk := pub(aliceSK)
	type field struct{ k, v string } // a key and its raw JSON value
	q := strconv.Quote
	render := func(fs []field, sep string) string {
		parts := make([]string, len(fs))
		for i, x := range fs {
			parts[i] = q(x.k) + ":" + x.v
		}
		return "{" + strings.Join(parts, ","+sep) + "}"
	}
	tagsJSON := func(tags [][]string) string {
		ts := make([]string, len(tags))
		for i, t := range tags {
			vs := make([]string, len(t))
			for j, v := range t {
				vs[j] = q(v)
			}
			ts[i] = "[" + strings.Join(vs, ",") + "]"
		}
		return "[" + strings.Join(ts, ",") + "]"
	}
	fields := func(ev nip01.Event, at string) []field {
		return []field{{"id", q(ev.ID)}, {"pubkey", q(ev.PubKey)}, {"created_at", at}, {"kind", strconv.Itoa(ev.Kind)},
			{"tags", tagsJSON(ev.Tags)}, {"content", q(ev.Content)}, {"sig", q(ev.Sig)}}
	}
	signed := func(at uint64, kind int, tags [][]string, content string) nip01.Event {
		if tags == nil {
			tags = [][]string{}
		}
		return sign(nip01.Event{PubKey: pk, CreatedAt: at, Kind: kind, Tags: tags, Content: content}, aliceSK)
	}
	set := func(fs []field, k, v string) []field {
		out := append([]field{}, fs...)
		for i := range out {
			if out[i].k == k {
				out[i].v = v
			}
		}
		return out
	}
	drop := func(fs []field, k string) []field {
		var out []field
		for _, x := range fs {
			if x.k != k {
				out = append(out, x)
			}
		}
		return out
	}
	rename := func(fs []field, k, to string) []field {
		out := append([]field{}, fs...)
		for i := range out {
			if out[i].k == k {
				out[i].k = to
			}
		}
		return out
	}
	ok := func(name, text string, ev nip01.Event, valid bool) {
		f.add("event read: "+name, "event_read", obj{"event_json": text},
			obj{"read": "ok", "id": evt.ID(&ev), "content": ev.Content, "valid": valid})
	}
	refused := func(name, text, code string) {
		f.add("event read: "+name, "event_read", obj{"event_json": text}, obj{"read": code})
	}
	malformed := func(name, text string) { refused(name+": malformed", text, evt.Malformed) }

	a := signed(created, 1, [][]string{{"t", "terms"}}, "fee 0%")
	b := signed(created, 1, [][]string{{"t", "terms"}}, "fee 10%")
	base := fields(a, jnum(created))
	ok("the canonical text: valid", render(base, ""), a, true)
	ok("whitespace between tokens: valid", render(base, "\n  "), a, true)
	rev := append([]field{}, base...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	ok("keys in another order: valid", render(rev, ""), a, true)

	// Keys: exact, each once, no other key.
	both := append(append([]field{}, base...), field{"ID", q(b.ID)}, field{"Content", q(b.Content)}, field{"Sig", q(b.Sig)})
	malformed("two events signed by one key in one object, the second under case-variant keys", render(both, ""))
	bothFirst := append([]field{{"ID", q(b.ID)}, {"Content", q(b.Content)}, {"Sig", q(b.Sig)}}, base...)
	malformed("the case-variant keys first", render(bothFirst, ""))
	malformed("content under CONTENT only", render(rename(base, "content", "CONTENT"), ""))
	malformed("kind under Kind only", render(rename(base, "kind", "Kind"), ""))
	malformed("content twice", render(append(append([]field{}, base...), field{"content", q(b.Content)}), ""))
	malformed("an unknown key", render(append(append([]field{}, base...), field{"relay", q("wss://relay.example.com")}), ""))
	malformed("no content", render(drop(base, "content"), ""))
	malformed("no pubkey", render(drop(base, "pubkey"), ""))
	ok("no sig: read, not signed", render(drop(base, "sig"), ""), a, false)
	ok("sig empty: read as absent, not signed", render(set(base, "sig", `""`), ""), a, false)
	noID := a
	noID.ID = ""
	ok("no id (a rumor): read, the id computed, not signed", render(drop(base, "id"), ""), noID, false)

	// Numbers: integer literals only.
	for _, c := range []struct{ name, k, v string }{
		{"created_at with a fraction", "created_at", "1731000000.0"},
		{"created_at with an exponent", "created_at", "1.731e9"},
		{"created_at with a zero exponent", "created_at", "1731000000e0"},
		{"created_at with a plus sign", "created_at", "+1731000000"},
		{"created_at with a leading zero", "created_at", "01731000000"},
		{"created_at negative", "created_at", "-1"},
		{"created_at as a string", "created_at", `"1731000000"`},
		{"created_at null", "created_at", "null"},
		{"kind 1.0", "kind", "1.0"},
		{"kind 1E0", "kind", "1E0"},
		{"kind as a string", "kind", `"1"`},
		{"tags null", "tags", "null"},
		{"tags an object", "tags", "{}"},
		{"a tag that is a string", "tags", `["t"]`},
		{"a tag element that is a number", "tags", `[["t",1]]`},
		{"a tag element that is null", "tags", `[["t",null]]`},
		{"content a number", "content", "1"},
		{"content null", "content", "null"},
		{"sig in upper case", "sig", q(strings.ToUpper(a.Sig))},
		{"id in upper case", "id", q(strings.ToUpper(a.ID))},
		{"pubkey in upper case", "pubkey", q(strings.ToUpper(a.PubKey))},
		{"sig of 63 bytes", "sig", q(a.Sig[:126])},
		{"id of 31 bytes", "id", q(a.ID[:62])},
		{"id null", "id", "null"},
	} {
		malformed(c.name, render(set(base, c.k, c.v), ""))
	}
	malformed("tags missing", render(drop(base, "tags"), ""))

	// Kind range 0…65535: signed events past it are not events.
	for _, k := range []uint64{65536, 70000, 1 << 31, 1<<53 - 1, 1<<53 + 1} {
		ev := signed(created, int(k), nil, "")
		malformed("kind "+strconv.FormatUint(k, 10)+" (signed)", render(fields(ev, jnum(created)), ""))
	}
	malformed("kind 2^64", render(set(base, "kind", "18446744073709551616"), ""))
	malformed("kind -1", render(set(base, "kind", "-1"), ""))
	k0 := signed(created, 0, nil, "")
	ok("kind 0 (signed): valid", render(fields(k0, jnum(created)), ""), k0, true)
	kmax := signed(created, 65535, nil, "")
	ok("kind 65535 (signed): valid", render(fields(kmax, jnum(created)), ""), kmax, true)

	// Empty tags: allowed, and part of the id.
	for _, c := range []struct {
		name string
		tags [][]string
	}{
		{"an empty tag first", [][]string{{}, {"t", "terms"}}},
		{"an empty tag last", [][]string{{"t", "terms"}, {}}},
		{"an empty tag alone", [][]string{{}}},
	} {
		ev := signed(created, 1, c.tags, "fee 0%")
		ok(c.name+" (signed): valid", render(fields(ev, jnum(created)), ""), ev, true)
	}

	// created_at: 0…2^53 − 1; past it the text is well formed but not valid, and no id is computed.
	top := signed(1<<53-1, 1, nil, "x")
	ok("created_at 2^53 - 1 (signed): valid", render(fields(top, jnum(1<<53-1)), ""), top, true)
	zero := signed(0, 1, nil, "x")
	ok("created_at 0 (signed): valid", render(fields(zero, "0"), ""), zero, true)
	for _, c := range []struct{ name, lit string }{
		{"2^53", "9007199254740992"}, {"2^53 + 1", "9007199254740993"}, {"2^63 + 5", "9223372036854775813"},
		{"2^64 - 1", "18446744073709551615"}, {"2^64", "18446744073709551616"}, {"10^30", "1000000000000000000000000000000"},
	} {
		refused("created_at "+c.name+": created-at-range", render(set(base, "created_at", c.lit), ""), evt.CreatedAtRange)
	}
	malformed("created_at 2^64 with kind 1.0 (malformed wins)", render(set(set(base, "created_at", "18446744073709551616"), "kind", "1.0"), ""))
	malformed("created_at 2^53 with an exponent (malformed wins)", render(set(base, "created_at", "9.007199254740992e15"), ""))

	// Not one object.
	malformed("an array", "["+render(base, "")+"]")
	malformed("a string", q("event"))
	malformed("null", "null")
	malformed("two objects", render(base, "")+" "+render(base, ""))
	malformed("data after the object", render(base, "")+"x")
	malformed("nesting past 64 levels", render(set(base, "tags", strings.Repeat("[", 70)+strings.Repeat("]", 70)), ""))
}
