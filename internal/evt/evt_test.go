package evt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
)

// fixedKey is the secret key TestCheckSigned signs with (P3F11-7): a fixed key gives one fixed sig, so the re-cased
// copies below always differ from it (a random key's sig starting with a digit made the old test pass or fail by chance).
const fixedKey = "7f7ff03d7f9ea7a1e1d4fe9f0b3c1a6d9b4c0f5e2a8d3b6c1e4f7a0d2c5b8e91"

// firstLetterUpper re-cases the first letter of s (a hex digit a–f), or returns s when it has none.
func firstLetterUpper(s string) string {
	if i := strings.IndexAny(s, "abcdef"); i >= 0 {
		return s[:i] + strings.ToUpper(s[i:i+1]) + s[i+1:]
	}
	return s
}

func TestCheckSigned(t *testing.T) {
	sk := fixedKey
	ev := nip01.Event{Kind: 1, CreatedAt: 1, Tags: [][]string{{"a", "1"}, {"b"}, {"a", "2"}}, Content: "x"}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if err := CheckSigned(&ev); err != nil {
		t.Fatal(err)
	}
	bad := ev
	bad.Content = "y"
	if CheckSigned(&bad) != ErrID {
		t.Fatal("tampered content")
	}
	bad = ev
	bad.Sig = "00" + ev.Sig[2:]
	if CheckSigned(&bad) != ErrSig {
		t.Fatal("tampered sig")
	}
	bad = ev
	bad.ID = "X"
	if CheckSigned(&bad) != ErrID {
		t.Fatal("bad id")
	}
	if ID(&ev) != ev.ID || !CheckID(&ev) {
		t.Fatal("id")
	}
	bad = ev
	bad.PubKey = strings.ToUpper(ev.PubKey)
	if CheckSigned(&bad) == nil {
		t.Fatal("uppercase pubkey")
	}
	// P3F10-3: sig is outside the id, so anyone can re-case it; the signature still verifies, the form does not.
	for _, s := range []string{strings.ToUpper(ev.Sig), firstLetterUpper(ev.Sig), ev.Sig[:126], ev.Sig + "00", ""} {
		if s == ev.Sig {
			t.Fatal("a re-cased sig equal to the sig: the fixed key no longer gives a sig with a letter")
		}
		bad = ev
		bad.Sig = s
		if s == strings.ToUpper(ev.Sig) && bad.Verify(nip01.WithoutPowCheck()) != nil {
			t.Fatal("nmilat refuses an upper-case sig: the case check is no longer the only guard")
		}
		if CheckSigned(&bad) != ErrSig {
			t.Fatalf("sig %q accepted", s)
		}
	}
	if !IsHex128(ev.Sig) || IsHex128(strings.ToUpper(ev.Sig)) || IsHex128(ev.Sig[:126]) {
		t.Fatal("IsHex128")
	}
	// A nonce tag is an SNP field here (SNP-06 orders, SNP-09 proofs), never NIP-13 proof of work.
	pow := nip01.Event{Kind: 1, CreatedAt: 1, Tags: [][]string{{"nonce", "abc", "40"}}}
	if err := pow.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if err := CheckSigned(&pow); err != nil {
		t.Fatalf("nonce tag read as proof of work: %v", err)
	}
	if Count(&ev, "a") != 2 || len(All(&ev, "a")) != 2 {
		t.Fatal("count")
	}
	if v, ok := Value(&ev, "a"); !ok || v != "1" {
		t.Fatal("value")
	}
	if _, ok := Value(&ev, "b"); ok {
		t.Fatal("value of a one-element tag")
	}
	if _, ok := First(&ev, "c"); ok {
		t.Fatal("first")
	}
}

func TestForms(t *testing.T) {
	for s, ok := range map[string]bool{"0": true, "10": true, "18446744073709551615": true, "": false, "01": false, "-1": false, "+1": false, "1.0": false, "18446744073709551616": false} {
		if _, got := ParseDecimal(s); got != ok {
			t.Errorf("ParseDecimal(%q) = %v", s, got)
		}
	}
	if !IsDecimal("18446744073709551616") || IsPositiveDecimal("0") || !IsPositiveDecimal("7") {
		t.Fatal("decimal")
	}
	for s, ok := range map[string]bool{"https://a.example": true, "https://a.example/x": true, "https://a.example/": false, "http://a.example": false, "https://": false, "https://u@a.example": false, "HTTPS://a.example": false} {
		if IsHTTPS(s) != ok {
			t.Errorf("IsHTTPS(%q)", s)
		}
	}
	if !IsWSS("wss://r.example") || IsWSS("ws://r.example") || IsWSS("wss://") {
		t.Fatal("wss")
	}
	if !IsHex64(string(make([]byte, 0))+"00000000000000000000000000000000000000000000000000000000000000ab") || IsHex64("AB") || IsLowerHex("0") || !IsLowerHex("") {
		t.Fatal("hex")
	}
	h := "00000000000000000000000000000000000000000000000000000000000000ab"
	if b, ok := ParseHex32(h); !ok || b[31] != 0xab || b[0] != 0 {
		t.Fatal("ParseHex32", b, ok)
	}
	for _, s := range []string{"", "ab", h[:62], h + "00", strings.ToUpper(h[:62]) + "AB", h[:63] + "g"} {
		if b, ok := ParseHex32(s); ok || b != [32]byte{} {
			t.Errorf("ParseHex32(%q) = %x, %v", s, b, ok)
		}
	}
}

// SNP-01 §Event ids (P3 R1 PAR-01/02): the id escapes controls without a short escape as \u00XX and writes U+007F
// and U+2028 verbatim; an unpaired surrogate escape decodes to U+FFFD. Attack: an id computed with a control
// character written verbatim (another SDK's serialization) never verifies.
func TestIDSerializationRule(t *testing.T) {
	const pk = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"
	ev := nip01.Event{PubKey: pk, CreatedAt: 1, Kind: 1, Tags: [][]string{{"t", "\x1f"}}, Content: "a\x01\x7f b"}
	s, err := ev.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if want := `[0,"` + pk + `",1,1,[["t","\u001f"]],"a\u0001` + "\x7f " + `b"]`; string(s) != want {
		t.Fatalf("%s", s)
	}
	h := sha256.Sum256([]byte(`[0,"` + pk + `",1,1,[["t","` + "\x1f" + `"]],"a` + "\x01\x7f " + `b"]`))
	ev.ID = hex.EncodeToString(h[:])
	if CheckID(&ev) {
		t.Fatal("a verbatim-control id verified")
	}
	var lone nip01.Event
	if err := json.Unmarshal([]byte(`{"pubkey":"`+pk+`","created_at":1,"kind":1,"tags":[["t","\udc00"]],"content":"x\ud800y"}`), &lone); err != nil {
		t.Fatal(err)
	}
	if lone.Content != "x�y" || lone.Tags[0][1] != "�" {
		t.Fatalf("%q %q", lone.Content, lone.Tags)
	}
}

// TestCheckShape (P3R3-ATT-03, PAR-05, PAR-01; P3F3-4): an event object no strict text gives is not valid, however
// it was signed: a kind past 65535 or below 0, a content or tag element that is not UTF-8.
func TestCheckShape(t *testing.T) {
	sk, err := utils.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	signed := func(kind int, content string, tags [][]string) nip01.Event {
		ev := nip01.Event{Kind: kind, CreatedAt: 1, Tags: tags, Content: content}
		if err := ev.Sign(sk); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	for _, ev := range []nip01.Event{
		signed(65536, "", nil), signed(70000, "", nil), signed(1<<31, "", nil), signed(-1, "", nil),
		signed(1, "ask\xe2\x82", nil), signed(1, "\xed\xa0\x80", nil), signed(1, "", [][]string{{"d", "ask\x80"}}),
		signed(1, "", [][]string{{"\xff"}}),
	} {
		if err := CheckSigned(&ev); !errors.Is(err, ErrMalformed) {
			t.Fatalf("kind %d content %q tags %q: %v", ev.Kind, ev.Content, ev.Tags, err)
		}
	}
	for _, ev := range []nip01.Event{signed(0, "", nil), signed(65535, "é中😀", [][]string{{}, {"t", "�"}})} {
		if err := CheckSigned(&ev); err != nil {
			t.Fatalf("kind %d: %v", ev.Kind, err)
		}
	}
}
