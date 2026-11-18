package evt

import (
	"errors"
	"strings"
	"testing"
)

const plainBase = `{"pubkey":"a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102","created_at":1731000000,"kind":1728,"tags":[["d","ask"]],"content":"x"}`

// TestReadPlaintext (P3F4-10): U+FFFD in any string of a seal or rumor — raw, as an escape in either case, or as an
// unpaired surrogate escape — is malformed, also past the created_at bound; a surrogate pair, other non-ASCII text and
// U+FFFD outside a string's value (nowhere it can be) are not. Read alone keeps reading such texts.
func TestReadPlaintext(t *testing.T) {
	for _, c := range []struct {
		name, text string
		code       string
	}{
		{"clean", plainBase, ""},
		{"a surrogate pair escape", strings.Replace(plainBase, `"x"`, `"😀"`, 1), ""},
		{"U+FFFE beside it", strings.Replace(plainBase, `"x"`, `"￾￼"`, 1), ""},
		{"raw U+FFFD in content", strings.Replace(plainBase, `"x"`, "\"a�b\"", 1), Malformed},
		{"\\ufffd in content", strings.Replace(plainBase, `"x"`, `"�"`, 1), Malformed},
		{"\\uFFFD in a tag", strings.Replace(plainBase, `"ask"`, `"ask�"`, 1), Malformed},
		{"an unpaired high surrogate", strings.Replace(plainBase, `"ask"`, `"\ud800"`, 1), Malformed},
		{"an unpaired low surrogate", strings.Replace(plainBase, `"x"`, `"\udc00x"`, 1), Malformed},
		{"U+FFFD in a tag name", strings.Replace(plainBase, `["d","ask"]`, `["d","ask"],["�"]`, 1), Malformed},
		{"created_at past 2^53", strings.Replace(plainBase, "1731000000", "9007199254740992", 1), CreatedAtRange},
		{"U+FFFD and created_at past 2^64: malformed wins",
			strings.Replace(strings.Replace(plainBase, "1731000000", "18446744073709551616", 1), `"x"`, `"�"`, 1), Malformed},
		{"invalid UTF-8", strings.Replace(plainBase, `"x"`, "\"\xff\"", 1), Malformed},
	} {
		_, err := ReadPlaintext([]byte(c.text))
		if got := ReadCode(err); got != c.code {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.code)
		}
		if c.code == Malformed && !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := Read([]byte(strings.Replace(plainBase, `"x"`, `"�"`, 1))); err != nil {
		t.Fatal("Read (an event, not a plaintext) keeps U+FFFD", err)
	}
}

// FuzzReadPlaintext: never panics; a text it reads, Read reads to the same event, holding no U+FFFD; a text Read
// refuses, it refuses.
func FuzzReadPlaintext(f *testing.F) {
	f.Add([]byte(plainBase))
	f.Add([]byte(strings.Replace(plainBase, `"x"`, `"�"`, 1)))
	f.Add([]byte(strings.Replace(plainBase, `"x"`, `"\ud800"`, 1)))
	f.Fuzz(func(t *testing.T, text []byte) {
		ev, err := ReadPlaintext(text)
		ev2, err2 := Read(text)
		switch {
		case err == nil:
			if err2 != nil || HasReplacement(&ev) || ev.Content != ev2.Content || len(ev.Tags) != len(ev2.Tags) {
				t.Fatalf("%q: %v / %v", text, err2, ev)
			}
		case err2 != nil && !errors.Is(err2, ErrCreatedAt) && ReadCode(err) != Malformed:
			t.Fatalf("%q: Read %v, ReadPlaintext %v", text, err2, err)
		}
	})
}
