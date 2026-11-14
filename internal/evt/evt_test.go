package evt

import (
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
)

func TestCheckSigned(t *testing.T) {
	sk, err := utils.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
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
