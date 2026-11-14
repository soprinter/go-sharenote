package uts46

import (
	"errors"
	"strings"
	"testing"
)

func TestToASCII(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	ok := map[string]string{
		"api.example":           "api.example",
		"API.Example":           "api.example",
		"bücher.example":        "xn--bcher-kva.example",
		"BÜCHER.example":        "xn--bcher-kva.example",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"XN--BCHER-KVA.example": "xn--bcher-kva.example",
		"faß.de":                "xn--fa-hia.de", // non-transitional: ß is kept
		"a．example":             "a.example",     // a full stop that maps to '.'
		"אב.example":            "xn--4dbc.example",
		"a·b.example":           "xn--ab-0ea.example", // CONTEXTO rules are not part of the processing
		"例え.テスト":                "xn--r8jz45g.xn--zckzah",
		l63 + ".example":        l63 + ".example",
		strings.Join([]string{l63, l63, l63, strings.Repeat("a", 61)}, "."): strings.Join([]string{l63, l63, l63, strings.Repeat("a", 61)}, "."),
	}
	for in, want := range ok {
		if got, err := ToASCII(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	refused := map[string]string{
		"under_score.example": "UseSTD3ASCIIRules",
		"-lead.example":       "CheckHyphens: leading hyphen",
		"trail-.example":      "CheckHyphens: trailing hyphen",
		"ab--cd.example":      "CheckHyphens: hyphens in positions 3 and 4",
		"☃.example":           "IDNA2008: U+2603 is NV8",
		"xn--n3h.example":     "IDNA2008: the A-label of U+2603",
		"᧚.example":           "IDNA2008: U+19DA is XV8",
		"a..b":                "VerifyDnsLength: empty label",
		".example":            "VerifyDnsLength: empty first label",
		"api.example.":        "VerifyDnsLength: the root label is empty",
		"a.example..":         "VerifyDnsLength: empty labels at the end",
		"":                    "VerifyDnsLength: empty name",
		l63 + "a.example":     "VerifyDnsLength: a 64-octet label",
		strings.Join([]string{l63, l63, l63, strings.Repeat("a", 62)}, "."): "VerifyDnsLength: 254 octets",
		"xn--zz.example":   "invalid Punycode",
		"xn--.example":     "empty Punycode",
		"xn--abc-.example": "Punycode decoding to ASCII only",
		"xn--ü.example":    "an xn-- label with non-ASCII",
		"xn--wca.example":  "an xn-- label of a mapped code point (U+00DC)",
		"xn--jm6c.example": "an xn-- label of a mapped code point (U+FB01)",
		"a‍b.example":      "CheckJoiners",
		"0a.א":             "CheckBidi: an LTR label starting with a digit in a Bidi domain name",
		"́a.example":       "a leading combining mark",
		"a b.example":      "UseSTD3ASCIIRules: space",
	}
	for in, why := range refused {
		if got, err := ToASCII(in); !errors.Is(err, ErrHost) {
			t.Errorf("%q (%s): %q %v, want refused", in, why, got, err)
		}
	}
}

func TestIDNA2008Excluded(t *testing.T) {
	if UnicodeVersion != "18.0.0" {
		t.Fatal(UnicodeVersion)
	}
	for _, r := range []rune{0x2603, 0x19DA, '_', ' ', 0x2600, 0x2613} {
		if !IDNA2008Excluded(r) {
			t.Errorf("%U: want NV8/XV8", r)
		}
	}
	for _, r := range []rune{'a', 'z', '0', '-', 0x00B7, 0x00FC, 0x05D0, 0x10FFFF} {
		if IDNA2008Excluded(r) {
			t.Errorf("%U: not NV8/XV8", r)
		}
	}
	for i := 1; i < len(idna2008Excluded); i++ {
		if idna2008Excluded[i][0] <= idna2008Excluded[i-1][1]+1 || idna2008Excluded[i][0] > idna2008Excluded[i][1] {
			t.Fatalf("ranges not sorted and merged at %d", i)
		}
	}
}
