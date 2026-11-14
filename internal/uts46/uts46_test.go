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
		"aẞb.example":           "assb.example", // Unicode 15.0 maps U+1E9E to "ss" (15.1 and later: to ß)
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
		"xn--zz.example":     "invalid Punycode",
		"xn--.example":       "empty Punycode",
		"xn--abc-.example":   "Punycode decoding to ASCII only",
		"xn--ü.example":      "an xn-- label with non-ASCII",
		"xn--wca.example":    "an xn-- label of a mapped code point (U+00DC)",
		"xn--jm6c.example":   "an xn-- label of a mapped code point (U+FB01)",
		"a‍b.example":        "CheckJoiners",
		"0a.א":               "CheckBidi: an LTR label starting with a digit in a Bidi domain name",
		"́a.example":         "a leading combining mark",
		"a b.example":        "UseSTD3ASCIIRules: space",
		"\U0002EBF0.example": "U+2EBF0 is assigned in Unicode 15.1, after the pinned 15.0",
		"xn--8g0n.example":   "the A-label of U+2EBF0 (15.1)",
		"\U000105C0.example": "U+105C0 is assigned in Unicode 16.0",
		"xn--4u8c.example":   "the A-label of U+105C0 (16.0)",
		"xn--ab-54s.example": "an xn-- label of a mapped code point (U+1E9E)",
		"a\uFFFDb.example":   "U+FFFD is disallowed",
		"a\xffb.example":     "invalid UTF-8",
	}
	for in, why := range refused {
		if got, err := ToASCII(in); !errors.Is(err, ErrHost) {
			t.Errorf("%q (%s): %q %v, want refused", in, why, got, err)
		}
	}
}

func TestLookup(t *testing.T) {
	if UnicodeVersion != "15.0.0" {
		t.Fatal(UnicodeVersion)
	}
	for r, want := range map[rune]Status{
		'a': Valid, '0': Valid, '-': Valid, 0x00B7: Valid, 0x00FC: Valid, 0x05D0: Valid,
		0x00DF: Valid, 0x03C2: Valid, 0x200C: Valid, 0x200D: Valid, // deviations, kept (non-transitional)
		0x2603: Excluded, 0x19DA: Excluded, 0x2600: Excluded, 0x2613: Excluded,
		'A': Mapped, 0x1E9E: Mapped, 0xFB01: Mapped, 0xFF0E: Mapped,
		0x00AD: Ignored, 0xFE0F: Ignored,
		'_': Disallowed, ' ': Disallowed, '/': Disallowed, 0x00A0: Disallowed, 0x2474: Disallowed,
		0xFFFD: Disallowed, 0x2EBF0: Disallowed, 0x105C0: Disallowed, 0x10FFFF: Disallowed,
	} {
		if got, _ := Lookup(r); got != want {
			t.Errorf("%U: status %d, want %d", r, got, want)
		}
	}
	if _, m := Lookup(0x1E9E); m != "ss" {
		t.Fatalf("U+1E9E maps to %q", m)
	}
	for i := 1; i < len(table); i++ {
		if table[i].lo <= table[i-1].hi || table[i].lo > table[i].hi {
			t.Fatalf("ranges not sorted at %d", i)
		}
	}
}
