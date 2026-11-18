package snp08

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ohstr/nmilat/keys"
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
// U+FFFD tag, sent with the raw bytes, is ErrSeal. Since P3F4-10 the texts with U+FFFD itself are malformed too.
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
		withFFFD := sealedPlain(t, text, owner, rigPub, false)
		if got, err := Unwrap(&withFFFD, rig); !errors.Is(err, ErrRumor) {
			t.Fatal("the U+FFFD text itself (P3F4-10)", got, err)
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
		if got, err := Unwrap(&sw, rig); !errors.Is(err, ErrSeal) {
			t.Fatal("the U+FFFD seal itself (P3F4-10)", got, err)
		}
		sw = sealedPlain(t, []byte(strings.Replace(string(sj), repl, bad, 1)), owner, rigPub, true)
		if _, err := Unwrap(&sw, rig); !errors.Is(err, ErrSeal) {
			t.Fatalf("seal % x: %v", bad, err)
		}
	}
}

// remoteSigner is a NIP-46 bunker as a reader sees it (P3R4-PAR-01): it decrypts with the key it holds and hands back
// a string it has already decoded — invalid bytes replaced its own way (one U+FFFD per byte, as Go's json.Marshal of
// a NIP-46 reply does), so the reader never sees them.
type remoteSigner struct{ keys.Sealer }

func (r remoteSigner) Decrypt(ctx context.Context, scheme, peer, ciphertext string) (string, error) {
	plain, err := r.Sealer.Decrypt(ctx, scheme, peer, ciphertext)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i := 0; i < len(plain); {
		c, n := utf8.DecodeRuneInString(plain[i:])
		if c == utf8.RuneError && n <= 1 {
			b.WriteRune(utf8.RuneError)
			i++
			continue
		}
		b.WriteString(plain[i : i+n])
		i += n
	}
	return b.String(), nil
}

// TestUnwrapRemoteSignerFFFD (P3R4-PAR-01, P3F4-10 attack): through a remote signer, a wrap whose rumor or seal
// plaintext holds invalid bytes reaches the reader as valid UTF-8 with U+FFFD in place of them: it is still dropped,
// as the local-key reader drops the bytes (ErrRumor / ErrSeal), so readers that differ only in their signer never
// compute different d values or ids for one wrap. U+FFFD written as an escape (�, �) or as an unpaired
// surrogate escape is malformed alike; a rumor holding it with created_at past 2^53 is malformed, never
// created-at-range; a clean wrap, and one with a surrogate pair escape, opens through the signer.
func TestUnwrapRemoteSignerFFFD(t *testing.T) {
	owner, rig := newKey(t), newKey(t)
	ownerPub, _ := utils.GetPublicKey(owner)
	rigPub, _ := utils.GetPublicKey(rig)
	sk, err := secretKey(rig)
	if err != nil {
		t.Fatal(err)
	}
	signer := remoteSigner{sk}
	// rumorWith: the ask's rumor text with d = "ask" + shown, its id computed over d as it reads (read), so the only
	// reason to drop it is the U+FFFD rule — never an id mismatch.
	rumorWith := func(read, shown string) ([]byte, string) {
		ask := Ask{Owner: ownerPub, CreatedAt: 1731000000, D: "ask" + read, Expiration: 1731086400, Binding: []byte{0xcd}}
		r := ask.Rumor()
		text, err := r.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		q, _ := json.Marshal("ask" + read)
		out := strings.Replace(string(text), string(q), `"ask`+shown+`"`, 1)
		if out == string(text) && shown != read {
			t.Fatalf("d %q not found in %s", read, text)
		}
		return []byte(out), r.ID
	}
	text, id := rumorWith("", "")
	clean := sealedPlain(t, text, owner, rigPub, false)
	if got, err := UnwrapWith(context.Background(), &clean, signer); err != nil || got.ID != id {
		t.Fatal("a clean wrap through the remote signer", got, err)
	}
	fffd := string(utf8.RuneError)
	for _, bad := range []string{"\xe2\x82", "\x80", "\xf0\x9f\x98", "\xed\xa0\x80"} {
		// The id over one U+FFFD per byte: what the signer hands back, so nip59 would accept it.
		raw, _ := rumorWith(strings.Repeat(fffd, len(bad)), bad)
		w := sealedPlain(t, raw, owner, rigPub, false)
		if got, err := UnwrapWith(context.Background(), &w, signer); !errors.Is(err, ErrRumor) || !errors.Is(err, errStrict) {
			t.Fatalf("rumor d % x through the signer: %v %v", bad, got, err)
		}
		if _, err := Unwrap(&w, rig); !errors.Is(err, ErrRumor) || !errors.Is(err, errStrict) {
			t.Fatalf("rumor d % x with the local key: %v", bad, err)
		}
	}
	for _, esc := range []string{`\ufffd`, `\uFFFD`, `\ud800`, `\udfff`, fffd} {
		raw, _ := rumorWith(fffd, esc)
		for _, s := range []keys.Sealer{signer, sk} {
			w := sealedPlain(t, raw, owner, rigPub, false)
			if got, err := UnwrapWith(context.Background(), &w, s); !errors.Is(err, ErrRumor) || !errors.Is(err, errStrict) {
				t.Fatalf("rumor d with %q: %v %v", esc, got, err)
			}
		}
	}
	pair, pid := rumorWith("\U0001F600", `\ud83d\ude00`)
	w := sealedPlain(t, pair, owner, rigPub, false)
	if got, err := UnwrapWith(context.Background(), &w, signer); err != nil || got.ID != pid {
		t.Fatal("a surrogate pair", got, err)
	}
	far, _ := rumorWith(fffd, `\ufffd`)
	far = []byte(strings.Replace(string(far), "1731000000", "18446744073709551616", 1))
	w = sealedPlain(t, far, owner, rigPub, false)
	if got, err := UnwrapWith(context.Background(), &w, signer); !errors.Is(err, ErrRumor) || !errors.Is(err, errStrict) {
		t.Fatal("U+FFFD with created_at 2^64: malformed, never created-at-range", got, err)
	}
	// The seal: signed over a tag holding U+FFFD.
	c, err := nip44.EncryptHex(string(text), owner, rigPub)
	if err != nil {
		t.Fatal(err)
	}
	seal := nip01.Event{Kind: KindSeal, Content: c, CreatedAt: 1, Tags: [][]string{{"x", "a�b"}}}
	if err := seal.Sign(owner); err != nil {
		t.Fatal(err)
	}
	sj, err := seal.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	sw := sealedPlain(t, sj, owner, rigPub, true)
	if _, err := UnwrapWith(context.Background(), &sw, signer); !errors.Is(err, ErrSeal) || !errors.Is(err, errStrict) {
		t.Fatal("seal through the signer", err)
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
