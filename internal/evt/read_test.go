package evt

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

const (
	pk  = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"
	id  = "0ebcb1a723b24f77f90309929207440e7cb2b25ae9c6d061e8e249d4e429ff75"
	sig = "012eaa3133309a2d66b47d8b1c5592053fc6460c39a5363389fb7252c1ef91ff4e20b4b3283bfd8b684b56369668a2eeee746e261f08e8022933aae01d8068a2"
)

func text(at, kind, tags, extra string) string {
	return `{"id":"` + id + `","pubkey":"` + pk + `","created_at":` + at + `,"kind":` + kind + `,"tags":` + tags +
		`,"content":"c","sig":"` + sig + `"` + extra + `}`
}

// P3 R2 PAR-01, ATT-03, PAR-02: SNP-01 §Reading an event, rule by rule, with the attacks the review found.
func TestRead(t *testing.T) {
	good := text("1731000000", "1", `[["t","x"]]`, "")
	ev, err := Read([]byte(good))
	if err != nil || ev.ID != id || ev.PubKey != pk || ev.CreatedAt != 1731000000 || ev.Kind != 1 || ev.Content != "c" ||
		ev.Sig != sig || !reflect.DeepEqual(ev.Tags, [][]string{{"t", "x"}}) {
		t.Fatal(ev, err)
	}
	for _, c := range []struct{ name, text string }{
		{"case-variant second content", text("1731000000", "1", `[]`, `,"Content":"d"`)},
		{"case-variant id", text("1731000000", "1", `[]`, `,"ID":"`+id+`"`)},
		{"duplicate key", text("1731000000", "1", `[]`, `,"content":"d"`)},
		{"unknown key", text("1731000000", "1", `[]`, `,"x":1`)},
		{"fraction", text("1731000000.0", "1", `[]`, "")},
		{"exponent", text("1731e6", "1", `[]`, "")},
		{"negative", text("-1", "1", `[]`, "")},
		{"plus", text("+1", "1", `[]`, "")},
		{"leading zero", text("01", "1", `[]`, "")},
		{"kind 65536", text("1", "65536", `[]`, "")},
		{"kind 99999", text("1", "99999", `[]`, "")},
		{"kind 100000", text("1", "100000", `[]`, "")},
		{"kind -0", text("1", "-0", `[]`, "")},
		{"kind 1.0", text("1", "1.0", `[]`, "")},
		{"tags null", text("1", "1", `null`, "")},
		{"tag string", text("1", "1", `["t"]`, "")},
		{"tag number", text("1", "1", `[[1]]`, "")},
		{"upper sig", strings.Replace(good, sig, strings.ToUpper(sig), 1)},
		{"upper id", strings.Replace(good, id, strings.ToUpper(id), 1)},
		{"upper pubkey", strings.Replace(good, pk, strings.ToUpper(pk), 1)},
		{"short sig", strings.Replace(good, sig, sig[2:], 1)},
		{"trailing", good + "{}"},
		{"array", "[" + good + "]"},
		{"empty", ""},
		{"deep", text("1", "1", strings.Repeat("[", 100)+strings.Repeat("]", 100), "")},
		{"malformed and past 2^64", text("18446744073709551616", "1.0", `[]`, "")},
		{"created_at string", text(`"1"`, "1", `[]`, "")},
	} {
		if _, err := Read([]byte(c.text)); !errors.Is(err, ErrMalformed) || ReadCode(err) != Malformed {
			t.Fatal(c.name, err)
		}
	}
	// Empty tags are read, in place.
	if ev, err := Read([]byte(text("1", "1", `[[],["t","x"],[]]`, ""))); err != nil || len(ev.Tags) != 3 || len(ev.Tags[0]) != 0 {
		t.Fatal(ev, err)
	}
	// id and sig are optional; "" is read as absent.
	for _, s := range []string{
		`{"pubkey":"` + pk + `","created_at":1,"kind":1,"tags":[],"content":""}`,
		`{"id":"","pubkey":"` + pk + `","created_at":1,"kind":1,"tags":[],"content":"","sig":""}`,
	} {
		if ev, err := Read([]byte(s)); err != nil || ev.ID != "" || ev.Sig != "" {
			t.Fatal(s, err)
		}
	}
	// The created_at bound: 2^53 − 1 read; past it created-at-range, saturated past 2^64 − 1.
	if ev, err := Read([]byte(text("9007199254740991", "65535", `[]`, ""))); err != nil || ev.CreatedAt != MaxCreatedAt || ev.Kind != 65535 {
		t.Fatal(ev, err)
	}
	for at, want := range map[string]uint64{"9007199254740992": 1 << 53, "18446744073709551615": math.MaxUint64,
		"18446744073709551616": math.MaxUint64, strings.Repeat("9", 400): math.MaxUint64} {
		ev, err := Read([]byte(text(at, "1", `[]`, "")))
		if !errors.Is(err, ErrCreatedAt) || ReadCode(err) != CreatedAtRange || ev.CreatedAt != want || ev.PubKey != pk {
			t.Fatal(at, ev, err)
		}
	}
	if ReadCode(nil) != "" {
		t.Fatal("ok code")
	}
}

// FuzzRead: Read never panics; an event it reads decodes to the same event under encoding/json (what nmilat's nip59
// and relay client use), and writing it back reads the same event — so a strictly read text is one event everywhere.
func FuzzRead(f *testing.F) {
	f.Add([]byte(text("1731000000", "1", `[["t","x"],[]]`, "")))
	f.Add([]byte(text("1731000000", "1", `[]`, `,"Content":"d"`)))
	f.Add([]byte(text("9007199254740992", "1", `[]`, "")))
	f.Add([]byte(`{"pubkey":"` + pk + `","created_at":1,"kind":1,"tags":[],"content":"\ud800"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		ev, err := Read(b)
		if err != nil {
			return
		}
		var loose nip01.Event
		if err := json.Unmarshal(b, &loose); err != nil {
			t.Fatalf("strict read, loose refused: %v", err)
		}
		if loose.Tags == nil {
			loose.Tags = [][]string{}
		}
		if !reflect.DeepEqual(ev, loose) {
			t.Fatalf("strict %+v loose %+v", ev, loose)
		}
		out, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Read(out)
		if err != nil || !reflect.DeepEqual(again, ev) {
			t.Fatalf("round trip %s: %v", out, err)
		}
	})
}

// TestReadInvalidUTF8 (P3R3-PAR-01, P3F3-4): a text with any invalid UTF-8 sequence is malformed — the bytes the
// review's gift-wrapped asks carried in d, each of which Go, JS and Python read three ways.
func TestReadInvalidUTF8(t *testing.T) {
	for _, bad := range []string{"\xe2\x82", "\x80", "\xf0\x9f\x98", "\xed\xa0\x80", "\xc0\xaf"} {
		for _, s := range []string{
			text("1731000000", "1", `[["d","ask`+bad+`"]]`, ""),
			strings.Replace(text("1731000000", "1", `[]`, ""), `"content":"c"`, `"content":"c`+bad+`"`, 1),
		} {
			if _, err := Read([]byte(s)); !errors.Is(err, ErrMalformed) || ReadCode(err) != Malformed {
				t.Fatalf("% x: %v", bad, err)
			}
		}
	}
}
