package snp08

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/utils"
)

// sealedPlain gift-wraps raw rumor bytes (a seal signed by sealer over them) to recipient, or — sealText set — raw
// seal bytes: the bytes a recipient decrypts, whatever they hold.
func sealedPlain(t *testing.T, plain []byte, sealer, recipient string, sealText bool) nip01.Event {
	t.Helper()
	sealJSON := plain
	if !sealText {
		c, err := nip44.EncryptHex(string(plain), sealer, recipient)
		if err != nil {
			t.Fatal(err)
		}
		seal := nip01.Event{Kind: KindSeal, Content: c, CreatedAt: 1, Tags: [][]string{}}
		if err := seal.Sign(sealer); err != nil {
			t.Fatal(err)
		}
		b, err := seal.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		sealJSON = b
	}
	ephemeral := newKey(t)
	c, err := nip44.EncryptHex(string(sealJSON), ephemeral, recipient)
	if err != nil {
		t.Fatal(err)
	}
	w := nip01.Event{Kind: KindGiftWrap, Content: c, CreatedAt: 1, Tags: [][]string{{"p", recipient}}}
	if err := w.Sign(ephemeral); err != nil {
		t.Fatal(err)
	}
	return w
}

// TestUnwrapInvalidUTF8 (P3R3-PAR-01, P3F3-4 attack): a gift-wrapped ask whose rumor plaintext holds invalid UTF-8 —
// the four sequences the review sent in d, which Go read with one U+FFFD per byte, JS with one per maximal subpart
// and Python not at all — is no rumor: ErrRumor. The rumor's id is made over U+FFFD in place of the bytes, so the
// reading this replaces (bytes as U+FFFD) unwrapped it as a valid ask with that id. A seal signed the same way over a
// U+FFFD tag, sent with the raw bytes, is ErrSeal. The texts with U+FFFD itself unwrap.
func TestUnwrapInvalidUTF8(t *testing.T) {
	owner, rig := newKey(t), newKey(t)
	ownerPub, _ := utils.GetPublicKey(owner)
	rigPub, _ := utils.GetPublicKey(rig)
	fffd := string(utf8.RuneError)
	for _, bad := range []string{"\xe2\x82", "\x80", "\xf0\x9f\x98", "\xed\xa0\x80"} {
		// One U+FFFD per invalid byte: the id Go's old reading computed.
		repl := strings.Repeat(fffd, len(bad))
		ask := Ask{Owner: ownerPub, CreatedAt: 1731000000, D: "ask" + repl, Expiration: 1731086400, Binding: []byte{0xcd}}
		r := ask.Rumor()
		text, err := r.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		ok := sealedPlain(t, text, owner, rigPub, false)
		if got, err := Unwrap(&ok, rig); err != nil || got.ID != r.ID {
			t.Fatal("the U+FFFD text itself", got, err)
		}
		raw := []byte(strings.Replace(string(text), "ask"+repl, "ask"+bad, 1))
		w := sealedPlain(t, raw, owner, rigPub, false)
		if got, err := Unwrap(&w, rig); !errors.Is(err, ErrRumor) {
			t.Fatalf("rumor d % x: %v %v", bad, got, err)
		}

		// The seal: valid, signed over a U+FFFD tag; sent with the raw bytes in its place.
		c, err := nip44.EncryptHex(string(text), owner, rigPub)
		if err != nil {
			t.Fatal(err)
		}
		seal := nip01.Event{Kind: KindSeal, Content: c, CreatedAt: 1, Tags: [][]string{{"x", repl}}}
		if err := seal.Sign(owner); err != nil {
			t.Fatal(err)
		}
		sj, err := seal.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		sw := sealedPlain(t, sj, owner, rigPub, true)
		if got, err := Unwrap(&sw, rig); err != nil || got.ID != r.ID {
			t.Fatal("the U+FFFD seal itself", got, err)
		}
		sw = sealedPlain(t, []byte(strings.Replace(string(sj), repl, bad, 1)), owner, rigPub, true)
		if _, err := Unwrap(&sw, rig); !errors.Is(err, ErrSeal) {
			t.Fatalf("seal % x: %v", bad, err)
		}
	}
}

// TestParseStatusValueless (P3R3-PAR-04): every status tag without its value makes the status malformed, in every
// state — never read as the tag left out (go and py read ["rate"] as no rate, js refused it).
func TestParseStatusValueless(t *testing.T) {
	d, e := strings.Repeat("5e", 32), strings.Repeat("ab", 32)
	status := func(tags ...[]string) *nip01.Event {
		return &nip01.Event{Kind: KindStatus, CreatedAt: 1731000000, Tags: tags}
	}
	run := [][]string{{"d", d}, {"e", e}, {"state", "running"}, {"g", "scrypt-aux"}, {"z", "12z00"}}
	if _, err := ParseStatus(status(run...)); err != nil {
		t.Fatal(err)
	}
	done := [][]string{{"d", d}, {"e", e}, {"state", "done"}}
	for _, c := range []struct {
		base [][]string
		tag  []string
	}{
		{run, []string{"rate"}}, {run, []string{"progress", "1"}}, {run, []string{"progress"}},
		{done, []string{"g"}}, {done, []string{"z"}}, {done, []string{"queue"}}, {done, []string{"reason"}},
		{done, []string{"e"}}, {done, []string{"d"}}, {done, []string{"state"}},
	} {
		tags := append(append([][]string{}, c.base...), c.tag)
		if _, err := ParseStatus(status(tags...)); !errors.Is(err, ErrStatus) {
			t.Fatalf("%q: %v", c.tag, err)
		}
	}
	// An empty tag and an unknown valueless tag are not status tags: ignored.
	if _, err := ParseStatus(status(append(append([][]string{}, run...), []string{}, []string{"x"})...)); err != nil {
		t.Fatal(err)
	}
}
