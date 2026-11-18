package evt

import (
	"regexp"
	"strings"
	"testing"
)

// P3F11-1 (SNP-01 §Decimals): a decimal is at most MaxDigits digits unless its SNP names another bound, refused by
// its length before it is converted.
func TestDecimalBound(t *testing.T) {
	long := "1" + strings.Repeat("0", 4399)
	for _, c := range []struct {
		s    string
		n    int
		want bool
	}{
		{"0", MaxDigits, true},
		{"1", MaxDigits, true},
		{strings.Repeat("9", 20), MaxDigits, true},
		{"1" + strings.Repeat("0", 20), MaxDigits, false}, // 21 digits
		{long, MaxDigits, false},
		{"01", MaxDigits, false},
		{"", MaxDigits, false},
		{"-1", MaxDigits, false},
		{"+1", MaxDigits, false},
		{"1 ", MaxDigits, false},
		{strings.Repeat("9", 160), MaxWeightDigits, true},
		{"1" + strings.Repeat("0", 160), MaxWeightDigits, false}, // 161 digits
		{long, MaxWeightDigits, false},
		{strings.Repeat("0", 4400) + "1", MaxWeightDigits, false},
	} {
		if got := IsDecimalN(c.s, c.n); got != c.want {
			t.Errorf("IsDecimalN(%.24q…, %d) = %v, want %v", c.s, c.n, got, c.want)
		}
		if v, ok := ParseBig(c.s, c.n); ok != c.want || ok && v.String() != c.s {
			t.Errorf("ParseBig(%.24q…, %d) = %v, %v", c.s, c.n, v, ok)
		}
	}
	if !IsDecimal(strings.Repeat("9", 20)) || IsDecimal("1"+strings.Repeat("0", 20)) || IsPositiveDecimal("0") || !IsPositiveDecimal("1") {
		t.Fatal("IsDecimal / IsPositiveDecimal bound")
	}
	if _, ok := ParsePositiveBig("0", MaxDigits); ok {
		t.Fatal("ParsePositiveBig 0")
	}
	// ParseDecimal: at most 20 digits and at most 2^64 − 1.
	for s, want := range map[string]bool{"18446744073709551615": true, "18446744073709551616": false, strings.Repeat("9", 20): false,
		"1" + strings.Repeat("0", 20): false, long: false, "0": true} {
		if _, ok := ParseDecimal(s); ok != want {
			t.Errorf("ParseDecimal(%.24q…) ok %v, want %v", s, ok, want)
		}
	}
	if _, ok := ParseNumber(long); ok {
		t.Fatal("ParseNumber of 4400 digits")
	}
}

// Attack: a decimal of megabytes from an untrusted event costs nothing — refused by its length, never scanned or
// converted, no allocation.
func TestDecimalBoundCost(t *testing.T) {
	huge := strings.Repeat("9", 8<<20)
	if a := testing.AllocsPerRun(10, func() {
		if IsDecimal(huge) || IsDecimalN(huge, MaxWeightDigits) {
			t.Fatal("read")
		}
		if _, ok := ParseBig(huge, MaxWeightDigits); ok {
			t.Fatal("read")
		}
		if _, ok := ParseDecimal(huge); ok {
			t.Fatal("read")
		}
	}); a != 0 {
		t.Fatalf("%v allocations refusing a long decimal", a)
	}
}

var decimalRE = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// FuzzDecimal: IsDecimalN is the canonical-decimal grammar with the length bound, and ParseBig gives the text back.
func FuzzDecimal(f *testing.F) {
	for _, s := range []string{"0", "01", "1", strings.Repeat("9", 20), "1" + strings.Repeat("0", 20), strings.Repeat("9", 161), "-1", "1e3", ""} {
		f.Add(s, uint8(20))
	}
	f.Fuzz(func(t *testing.T, s string, n uint8) {
		want := len(s) <= int(n) && decimalRE.MatchString(s)
		if got := IsDecimalN(s, int(n)); got != want {
			t.Fatalf("IsDecimalN(%q, %d) = %v, want %v", s, n, got, want)
		}
		if v, ok := ParseBig(s, int(n)); ok != want || ok && v.String() != s {
			t.Fatalf("ParseBig(%q, %d) = %v, %v", s, n, v, ok)
		}
		if v, ok := ParseDecimal(s); ok && (len(s) > MaxDigits || !decimalRE.MatchString(s) || v == 0 && s != "0") {
			t.Fatalf("ParseDecimal(%q) = %d", s, v)
		}
	})
}

// Attack: an event whose created_at or kind literal is megabytes of digits is refused by the literal's length —
// created-at-range or malformed — never converted (SNP-01 §Decimals and §Reading an event).
func TestReadLongLiterals(t *testing.T) {
	long := "1" + strings.Repeat("0", 1<<20)
	text := func(createdAt, kind string) []byte {
		return []byte(`{"pubkey":"` + strings.Repeat("a", 64) + `","created_at":` + createdAt + `,"kind":` + kind + `,"tags":[],"content":""}`)
	}
	code := func(b []byte) string { _, err := Read(b); return ReadCode(err) }
	if got := code(text(long, "1")); got != CreatedAtRange {
		t.Fatalf("created_at of 2^20 digits: %q", got)
	}
	if got := code(text("1"+strings.Repeat("0", 16), "1")); got != CreatedAtRange {
		t.Fatalf("created_at of 17 digits: %q", got)
	}
	if got := code(text("1731000000", long)); got != Malformed {
		t.Fatalf("kind of 2^20 digits: %q", got)
	}
}
