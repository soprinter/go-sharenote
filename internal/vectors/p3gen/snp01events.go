package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// snp01EventsFile: NIP-01 event ids over the characters SDKs serialize differently (SNP-01 §Event ids, P3 R1
// PAR-01/02). Each case is an event as JSON text (`event_json`, so it can hold escapes no decoded string keeps: a lone
// surrogate) with the id a reader computes and whether the event verifies. The rule: `"` and `\` escaped, U+0008,
// U+0009, U+000A, U+000C, U+000D as \b \t \n \f \r, every other character below U+0020 as \u00XX (lowercase hex),
// every other character verbatim (U+007F, U+2028, `<&>`, non-ASCII); an unpaired surrogate escape is read as U+FFFD
// before the id is computed. The expectations are stated here from that rule — the id is the hash of the
// serialization written out by hand below — and the SDKs compute them.
func snp01EventsFile() *file {
	f := &file{snp: "SNP-01 (P3)", about: "NIP-01 event ids (SNP-01 §Event ids): events whose content or tag values hold " +
		"control characters, U+007F, U+2028, HTML characters, non-ASCII text, a surrogate pair and unpaired surrogates, " +
		"each as JSON text (event_json) with the id a reader computes, its serialization, and whether it verifies; " +
		"events signed over another serialization (control characters verbatim, a surrogate kept escaped) do not. " +
		"event_read (SNP-01 §Reading an event): event texts every reader classifies alike — malformed (keys in another case, " +
		"twice or unknown; numbers with a fraction, exponent, sign or leading zero; kind past 65535; tags null or missing; " +
		"upper-case hex), created-at-range (created_at at or past 2^53, up to and past 2^64: no id computed), or ok with " +
		"the id, the content read and whether it verifies (empty tags included). " +
		"plaintext_read (SNP-01 §Reading JSON, P3F4-10): a gift wrap's seal or rumor plaintext as bytes (event_hex), " +
		"read like event_read, and malformed when any string holds U+FFFD — raw, as an escape in either case, or as an " +
		"unpaired surrogate escape — before the created_at bound."}
	pk := pub(aliceSK)
	// ser writes the NIP-01 serialization by the rule, from the decoded strings.
	esc := func(s string) string {
		var b strings.Builder
		b.WriteByte('"')
		for _, r := range s {
			switch r {
			case '"':
				b.WriteString(`\"`)
			case '\\':
				b.WriteString(`\\`)
			case '\b':
				b.WriteString(`\b`)
			case '\t':
				b.WriteString(`\t`)
			case '\n':
				b.WriteString(`\n`)
			case '\f':
				b.WriteString(`\f`)
			case '\r':
				b.WriteString(`\r`)
			default:
				if r < 0x20 {
					b.WriteString(`\u00`)
					b.WriteString(hex.EncodeToString([]byte{byte(r)}))
				} else {
					b.WriteRune(r)
				}
			}
		}
		b.WriteByte('"')
		return b.String()
	}
	ser := func(ev *nip01.Event) string {
		tags := make([]string, len(ev.Tags))
		for i, t := range ev.Tags {
			vs := make([]string, len(t))
			for j, v := range t {
				vs[j] = esc(v)
			}
			tags[i] = "[" + strings.Join(vs, ",") + "]"
		}
		return `[0,"` + ev.PubKey + `",` + jnum(ev.CreatedAt) + `,` + jnum(uint64(ev.Kind)) + `,[` + strings.Join(tags, ",") + `],` + esc(ev.Content) + `]`
	}
	idOf := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	text := func(ev nip01.Event) string {
		b, err := json.Marshal(ev)
		must(err)
		return string(b)
	}
	add := func(name, eventJSON string, decoded *nip01.Event, valid bool) {
		s := ser(decoded)
		f.add("event id: "+name, "event_id", obj{"event_json": eventJSON}, obj{"id": idOf(s), "serialized": s, "valid": valid})
	}
	mk := func(content string, tags [][]string) nip01.Event {
		ev := nip01.Event{PubKey: pk, CreatedAt: created, Kind: 1, Tags: tags, Content: content}
		if ev.Tags == nil {
			ev.Tags = [][]string{}
		}
		return ev
	}
	signedOK := func(name, content string, tags [][]string) {
		ev := sign(mk(content, tags), aliceSK)
		if ev.ID != idOf(ser(&ev)) || evt.CheckSigned(&ev) != nil {
			panic(name + ": the reference serialization and nmilat's differ")
		}
		add(name, text(ev), &ev, true)
	}
	for _, c := range []struct{ name, s string }{
		{"U+0000 in content", "a\x00b"}, {"U+0001 in content", "a\x01b"}, {"U+000B in content", "a\x0bb"},
		{"U+001F in content", "a\x1fb"}, {"U+007F in content (verbatim)", "a\x7fb"},
		{"U+2028 and U+2029 in content (verbatim)", "a b c"}, {"HTML characters (verbatim)", "<a href=\"x\">&amp;</a>"},
		{"non-ASCII text (verbatim)", "é ü 中 😀"}, {"the short escapes", "\b\t\n\f\r\"\\/"},
	} {
		signedOK(c.name, c.s, nil)
	}
	signedOK("U+0001 and U+001F in a tag value", "", [][]string{{"t", "x\x01y\x1fz"}})

	// Signed over the control character written verbatim (not this rule): the id does not match.
	ev := sign(mk("a\x01b", nil), aliceSK)
	verbatim := `[0,"` + pk + `",` + jnum(created) + `,1,[],"a` + "\x01" + `b"]`
	ev.ID = idOf(verbatim)
	add("id over U+0001 written verbatim: invalid", text(ev), &ev, false)

	// An unpaired surrogate escape reads as U+FFFD: an event signed over U+FFFD verifies with the escape in its JSON.
	for _, c := range []struct{ name, esc string }{{"a lone high surrogate", `\ud800`}, {"a lone low surrogate", `\udc00`}} {
		ev := sign(mk("x�y", [][]string{{"t", "�"}}), aliceSK)
		js := strings.ReplaceAll(text(ev), "�", c.esc)
		if strings.Contains(js, "�") || !strings.Contains(js, c.esc) {
			panic("surrogate substitution")
		}
		add(c.name+" in content and a tag: read as U+FFFD, valid", js, &ev, true)
	}
	// Signed over the surrogate kept escaped (\ud800 in the serialization): its id is not the rule's.
	ev = sign(mk("x�y", nil), aliceSK)
	ev.ID = idOf(`[0,"` + pk + `",` + jnum(created) + `,1,[],"x\ud800y"]`)
	js := strings.ReplaceAll(text(ev), "�", `\ud800`)
	add("id over a lone surrogate kept escaped: invalid", js, &ev, false)
	// A surrogate pair escape is one character: the same id as the character itself.
	ev = sign(mk("😀", nil), aliceSK)
	add("a surrogate pair escape: the character it encodes", strings.ReplaceAll(text(ev), "😀", `😀`), &ev, true)
	eventReadCases(f)
	return f
}

func jnum(n uint64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
