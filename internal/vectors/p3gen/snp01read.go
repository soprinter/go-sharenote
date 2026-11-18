package main

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// field is an event key and its raw JSON value.
type field struct{ k, v string }

// eventReadCases: how every SDK reads an event's JSON text (SNP-01 §Reading an event, P3 R2 PAR-01, ATT-03, PAR-02).
// Each case is an event_json text and the outcome a reader computes: "malformed" (any rule broken), "created-at-range"
// (well formed, created_at above 2^53 − 1: no id is computed), or "ok" with the id it computes, the content it reads
// and whether the event verifies. The texts are the mutations the R2 review found SDKs reading differently: keys in
// another case or twice (one text signing two contents), numbers with a fraction, exponent, sign or leading zero,
// kinds out of range, empty tags, tags null or missing, upper-case hex, created_at at and past 2^53 and 2^64.
// Expectations are stated by hand from the rule; the SDKs compute them.
func eventReadCases(f *file) {
	pk := pub(aliceSK)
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
	// P3F11-1 (SNP-01 §Decimals): a literal past its bound is refused by its length, never converted.
	malformed("kind of 21 digits", render(set(base, "kind", digits(21)), ""))
	malformed("kind of 4400 digits", render(set(base, "kind", digits(longDigits)), ""))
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
		{"of 21 digits", digits(21)}, {"of 4400 digits (P3F11-1: by its length)", digits(longDigits)},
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

	// P3R3-PAR-01 (P3F3-4): a text that is not valid UTF-8 is malformed — never read with U+FFFD. Such bytes reach a
	// reader only as a NIP-44 plaintext (relay frames are UTF-8), so the case is the text as bytes (event_hex): the d
	// values of the review's four gift-wrapped asks, and an overlong form in the content.
	hexCase := func(name, text string, expect obj) {
		f.add("event read: "+name, "event_read", obj{"event_hex": hex.EncodeToString([]byte(text))}, expect)
	}
	for _, c := range []struct{ name, bytes string }{
		{"E2 82 (a truncated sequence)", "\xe2\x82"}, {"80 (a stray continuation byte)", "\x80"},
		{"F0 9F 98 (a truncated 4-byte sequence)", "\xf0\x9f\x98"}, {"ED A0 80 (an encoded surrogate)", "\xed\xa0\x80"},
	} {
		tagged := render(fields(signed(created, 1, [][]string{{"d", "ask"}}, ""), jnum(created)), "")
		hexCase("d \"ask\" then "+c.name+": malformed", strings.Replace(tagged, `"ask"`, `"ask`+c.bytes+`"`, 1),
			obj{"read": evt.Malformed})
	}
	hexCase("content holding C0 AF (an overlong form): malformed",
		strings.Replace(render(base, ""), `"fee 0%"`, `"fee 0%\xc0\xaf"`, 1), obj{"read": evt.Malformed})
	hexCase("a stray FF after the object: malformed", render(base, "")+"\xff", obj{"read": evt.Malformed})
	utf := signed(created, 1, [][]string{{"d", "ask é"}}, "é 中 😀")
	f.add("event read: valid UTF-8 given as bytes (event_hex): valid", "event_read",
		obj{"event_hex": hex.EncodeToString([]byte(render(fields(utf, jnum(created)), "")))},
		obj{"read": "ok", "id": evt.ID(&utf), "content": utf.Content, "valid": true})

	// P3R3-LAT-01 (P3F3-7): at most 65 536 JSON values per text, the outermost included, keys not. The object (1) and
	// its seven values hold 8; each empty tag is one more.
	empties := func(n int) [][]string {
		t := make([][]string, n)
		for i := range t {
			t[i] = []string{}
		}
		return t
	}
	atBudget := signed(created, 1, empties(65536-8), "")
	ok("65 536 values (65 528 empty tags, signed): valid", render(fields(atBudget, jnum(created)), ""), atBudget, true)
	overBudget := signed(created, 1, empties(65536-8+1), "")
	malformed("65 537 values (65 529 empty tags, signed)", render(fields(overBudget, jnum(created)), ""))

	plaintextCases(f, render, fields, signed)
	eventObjectCases(f, a, b, signed)
}

// plaintextCases: a gift wrap's seal or rumor plaintext (SNP-01 §Reading JSON, P3F4-10, P3R4-PAR-01), given as its
// bytes (event_hex), read as event_read reads an event text, and then U+FFFD in any string — raw, as an escape in
// either case, or as an unpaired surrogate escape — makes it malformed, before the created_at bound: a remote signer
// (NIP-46) hands back a plaintext it already decoded with its own replacement policy, so every reader drops what any
// reader might have replaced. Each U+FFFD case is signed over the text as it reads (the id over U+FFFD), so only this
// rule refuses it; event_read reads the same texts as valid events.
func plaintextCases(f *file, render func([]field, string) string, fields func(nip01.Event, string) []field,
	signed func(uint64, int, [][]string, string) nip01.Event) {
	add := func(name, text string, expect obj) {
		f.add("plaintext read: "+name, "plaintext_read", obj{"event_hex": hex.EncodeToString([]byte(text))}, expect)
	}
	okCase := func(name string, ev nip01.Event, text string) {
		add(name, text, obj{"read": "ok", "id": evt.ID(&ev), "content": ev.Content, "valid": evt.CheckSigned(&ev) == nil})
	}
	clean := signed(created, 1728, [][]string{{"d", "ask"}}, "x")
	okCase("a clean rumor text: ok", clean, render(fields(clean, jnum(created)), ""))
	rumor := clean
	rumor.Sig = ""
	okCase("an unsigned rumor (no sig): ok, not signed", rumor, render(drop2(fields(clean, jnum(created)), "sig"), ""))
	pair := signed(created, 1728, [][]string{{"d", "ask\U0001F600"}}, "x")
	okCase("a surrogate pair escape: ok", pair, strings.Replace(render(fields(pair, jnum(created)), ""), "\U0001F600", `\ud83d\ude00`, 1))
	other := signed(created, 1728, [][]string{{"d", "ask\uFFFE\uFFFC"}}, "\u00e9")
	okCase("U+FFFE, U+FFFC and other non-ASCII text: ok", other, render(fields(other, jnum(created)), ""))
	withD := signed(created, 1728, [][]string{{"d", "ask\uFFFD"}}, "x")
	dText := render(fields(withD, jnum(created)), "")
	add("U+FFFD in d, as bytes EF BF BD (signed over it): malformed", dText, obj{"read": evt.Malformed})
	for _, esc := range []string{`\ufffd`, `\uFFFD`, `\ud800`, `\udbff`, `\udc00`, `\udfff`} {
		add("d holding "+esc+" (signed over U+FFFD): malformed", strings.Replace(dText, "ask\uFFFD", "ask"+esc, 1), obj{"read": evt.Malformed})
	}
	withC := signed(created, 1728, [][]string{{"d", "ask"}}, "fee \uFFFD")
	add("U+FFFD in content: malformed", render(fields(withC, jnum(created)), ""), obj{"read": evt.Malformed})
	withN := signed(created, 1728, [][]string{{"d", "ask"}, {"\uFFFD"}}, "x")
	add("U+FFFD as a tag's name: malformed", render(fields(withN, jnum(created)), ""), obj{"read": evt.Malformed})
	add("invalid bytes FF in d: malformed", strings.Replace(dText, "ask\uFFFD", "ask\xff", 1), obj{"read": evt.Malformed})
	far := fields(clean, "18446744073709551616")
	add("created_at 2^64, no U+FFFD: created-at-range", render(far, ""), obj{"read": evt.CreatedAtRange})
	add("created_at 2^64 with \\ufffd in d: malformed (before the created_at bound)",
		strings.Replace(render(far, ""), `"ask"`, `"ask\ufffd"`, 1), obj{"read": evt.Malformed})
}

// drop2 is fields without key k.
func drop2(fs []field, k string) []field {
	var out []field
	for _, x := range fs {
		if x.k != k {
			out = append(out, x)
		}
	}
	return out
}

// eventObjectCases: an event given as an object to an SDK's verifier (P3R3-ATT-03, PAR-05; P3F3-4) — what a JS or
// Python app holds after its own JSON parse, or builds. The object is valid only when it is what §Reading an event
// reads and it verifies: no key outside the seven (a case-variant Content beside content, an unknown key), kind
// 0…65535, created_at at most 2^53 − 1, each value of its type. Go has no such object (a struct holds the seven): its
// CLI reads the object's JSON text with snp01.ReadEvent, then evt.CheckSigned.
func eventObjectCases(f *file, a, b nip01.Event, signed func(uint64, int, [][]string, string) nip01.Event) {
	asObj := func(ev nip01.Event) obj {
		tags := make([]any, len(ev.Tags))
		for i, t := range ev.Tags {
			tags[i] = strs(t)
		}
		return obj{"id": ev.ID, "pubkey": ev.PubKey, "created_at": ev.CreatedAt, "kind": ev.Kind, "tags": tags,
			"content": ev.Content, "sig": ev.Sig}
	}
	with := func(o obj, k string, v any) obj {
		out := obj{}
		for kk, vv := range o {
			out[kk] = vv
		}
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
		return out
	}
	add := func(name string, o obj, valid bool) {
		f.add("event object: "+name, "event_verify", obj{"event_object": o}, obj{"valid": valid})
	}
	base := asObj(a)
	add("the canonical event: valid", base, true)
	add("a second, case-variant Content (another signed version's)", with(base, "Content", b.Content), false)
	add("ID and Sig beside id and sig", with(with(base, "ID", b.ID), "Sig", b.Sig), false)
	add("an unknown key", with(base, "relay", "wss://relay.example.com"), false)
	add("no sig", with(base, "sig", nil), false)
	add("content a number", with(base, "content", 1), false)
	add("a tag element a number", with(base, "tags", []any{[]any{"t", 1}}), false)
	add("no tags", with(base, "tags", nil), false)
	for _, k := range []int{65536, 70000, 1 << 31} {
		add(fmt.Sprintf("kind %d (signed)", k), asObj(signed(created, k, nil, "")), false)
	}
	add("kind 65535 (signed): valid", asObj(signed(created, 65535, nil, "")), true)
	add("kind 0 (signed): valid", asObj(signed(created, 0, nil, "")), true)
	add("created_at 2^53 (signed)", asObj(signed(1<<53, 1, nil, "x")), false)
	add("created_at 2^53 - 1 (signed): valid", asObj(signed(1<<53-1, 1, nil, "x")), true)
	add("an empty tag (signed): valid", asObj(signed(created, 1, [][]string{{}, {"t", "terms"}}, "fee 0%")), true)
	add("pubkey in upper case", with(base, "pubkey", strings.ToUpper(a.PubKey)), false)
	// P3F10-3: sig is outside the id, so anyone can re-case a signed event; the signature still verifies (BIP-340
	// decodes either case), the object is not SNP-01's.
	add("sig in upper case (still a valid BIP-340 signature)", with(base, "sig", strings.ToUpper(a.Sig)), false)
	add("id in upper case", with(base, "id", strings.ToUpper(a.ID)), false)
}
