package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/soprinter/go-sharenote/v2/internal/race"
)

func TestParse(t *testing.T) {
	v, err := Parse([]byte(` {"a":[1,"x",true,null,{"b":-2.5e3}]} `))
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*Object)
	if len(o.Keys) != 1 || o.Keys[0] != "a" {
		t.Fatal(o)
	}
	a := o.Vals["a"].([]any)
	if a[0] != json.Number("1") || a[1] != "x" || a[2] != true || a[3] != nil || a[4].(*Object).Vals["b"] != json.Number("-2.5e3") {
		t.Fatal(a)
	}
	b, err := json.Marshal(o)
	if err != nil || string(b) != `{"a":[1,"x",true,null,{"b":-2.5e3}]}` {
		t.Fatal(string(b), err)
	}
	// Attacks: duplicate keys at any depth (exact, case-sensitive: "a" and "A" are two keys), nesting past MaxDepth,
	// trailing data, a second value, invalid JSON.
	for _, s := range []string{`{"a":1,"a":2}`, `{"x":{"a":1,"a":1}}`, `[{"k":1,"k":1}]`, strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1),
		`{} {}`, `{}x`, `{"a":01}`, `{"a":+1}`, `{'a':1}`, ``, `{"a":1,}`, `[1,]`, "\ufeff{}"} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrSyntax) {
			t.Fatalf("%.80q: %v", s, err)
		}
	}
	if _, err := Parse([]byte(`{"a":1,"A":2}`)); err != nil {
		t.Fatal("case-distinct keys are distinct", err)
	}
	if _, err := Parse([]byte(strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth))); err != nil {
		t.Fatal("MaxDepth itself", err)
	}
	// An unpaired surrogate escape reads as U+FFFD; invalid UTF-8 anywhere makes the text malformed (P3F3-4).
	if v, err := Parse([]byte("[\"\\ud800\",\"\\udc00\\ud800x\",\"\\ud83d\\ude00\"]")); err != nil ||
		v.([]any)[0] != "\ufffd" || v.([]any)[1] != "\ufffd\ufffdx" || v.([]any)[2] != "\U0001F600" {
		t.Fatal(v, err)
	}
	// A million levels deep is refused without recursion.
	if _, err := Parse([]byte(strings.Repeat("[", 1_000_000))); !errors.Is(err, ErrSyntax) {
		t.Fatal(err)
	}
}

func TestIntegerLiterals(t *testing.T) {
	for s, want := range map[string][2]bool{"0": {true, true}, "7": {true, true}, "10": {true, true}, "-7": {false, true},
		"-0": {false, false}, "01": {false, false}, "+1": {false, false}, "1.0": {false, false}, "1e3": {false, false},
		"": {false, false}, "-": {false, false}, "- 1": {false, false}, "1 ": {false, false}, "-01": {false, false}} {
		if IsUint(s) != want[0] || IsInt(s) != want[1] {
			t.Fatal(s)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":"c"}]}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := Parse(b)
		if err != nil {
			return
		}
		// What Parse reads, written back, reads the same and is valid JSON for encoding/json.
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(out) {
			t.Fatalf("%s", out)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("re-read %s: %v", out, err)
		}
	})
}

// TestInvalidUTF8 (P3R3-PAR-01): a text holding any byte sequence that is not UTF-8 — a stray continuation byte, a
// truncated sequence, an overlong form, an encoded surrogate, a code point past U+10FFFF — is refused, inside a string,
// a key or between tokens; never read as U+FFFD.
func TestInvalidUTF8(t *testing.T) {
	for _, bad := range []string{"\x80", "\xe2\x82", "\xf0\x9f\x98", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80", "\xff"} {
		for _, s := range []string{`{"d":"ask` + bad + `"}`, `{"` + bad + `":1}`, `[1]` + bad, bad + `[1]`} {
			if _, err := Parse([]byte(s)); !errors.Is(err, ErrSyntax) {
				t.Fatalf("% x: %v", s, err)
			}
		}
	}
	if v, err := Parse([]byte(`["é中😀"]`)); err != nil || v.([]any)[0] != "é中😀" {
		t.Fatal(v, err)
	}
}

// TestValueBudget (P3R3-LAT-01): MaxValues values are read, one more is refused; keys are not values.
func TestValueBudget(t *testing.T) {
	arr := func(n int) []byte { // one array holding n − 1 zeros: n values
		return []byte("[" + strings.TrimSuffix(strings.Repeat("0,", n-1), ",") + "]")
	}
	if _, err := Parse(arr(MaxValues)); err != nil {
		t.Fatal("MaxValues values", err)
	}
	if _, err := Parse(arr(MaxValues + 1)); !errors.Is(err, ErrSyntax) {
		t.Fatal("MaxValues + 1 values", err)
	}
	// An object of k keys holds k + 1 values.
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < MaxValues-1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":null`)
	}
	b.WriteString("}")
	if _, err := Parse([]byte(b.String())); err != nil {
		t.Fatal("object of MaxValues − 1 keys", err)
	}
	// Every kind of value counts.
	for _, v := range []string{`""`, `true`, `false`, `null`, `1`, `{}`, `[]`} {
		s := "[" + strings.Repeat(v+",", MaxValues-1) + v + "]"
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrSyntax) {
			t.Fatalf("%s × MaxValues in an array: %v", v, err)
		}
	}
}

// TestValueBudgetCost (P3R3-LAT-01 attack): a 1 MiB text of 500k tiny values is refused once the budget is spent:
// at most one allocation per value read and a few MB, never in proportion to the text (the token reader it replaced
// made 3.1M allocations and 110 MB for it); the time (~5 ms on a quiet core, BenchmarkParseValueFlood) is asserted
// with a margin for a loaded host.
func TestValueBudgetCost(t *testing.T) {
	text := []byte(`{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 500_000), ",") + `]}`)
	allocs := testing.AllocsPerRun(3, func() {
		if _, err := Parse(text); !errors.Is(err, ErrSyntax) {
			t.Fatal(err)
		}
	})
	if allocs > MaxValues+64 {
		t.Fatalf("%v allocations refusing a 500k-value text (budget %d values)", allocs, MaxValues)
	}
	if race.Enabled || testing.Short() {
		return
	}
	best := time.Hour
	for i := 0; i < 5; i++ {
		start := time.Now()
		_, _ = Parse(text)
		best = min(best, time.Since(start))
	}
	if best > 50*time.Millisecond {
		t.Fatalf("refusing a 500k-value text took %v", best)
	}
}

// tokenParse is the reader before P3R3-LAT-01 (encoding/json tokens), with the UTF-8 rule and the value budget
// added: the reference the scanner must equal on every input (FuzzParseDifferential).
func tokenParse(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, ErrSyntax
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	n := 0
	var value func(depth int) (any, error)
	value = func(depth int) (any, error) {
		if n++; n > MaxValues {
			return nil, ErrSyntax
		}
		tok, err := d.Token()
		if err != nil {
			return nil, ErrSyntax
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return tok, nil
		}
		if depth > MaxDepth {
			return nil, ErrSyntax
		}
		switch delim {
		case '{':
			o := &Object{Vals: map[string]any{}}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, ErrSyntax
				}
				k, _ := kt.(string)
				if _, dup := o.Vals[k]; dup {
					return nil, ErrSyntax
				}
				v, err := value(depth + 1)
				if err != nil {
					return nil, err
				}
				o.Keys = append(o.Keys, k)
				o.Vals[k] = v
			}
			if _, err := d.Token(); err != nil {
				return nil, ErrSyntax
			}
			return o, nil
		case '[':
			a := []any{}
			for d.More() {
				v, err := value(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, ErrSyntax
			}
			return a, nil
		}
		return nil, ErrSyntax
	}
	v, err := value(1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrSyntax
	}
	return v, nil
}

var differentialSeeds = []string{
	`{"a":[1,{"b":"c"}]}`, `{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `["\ud800\u0041","\udc00","\ud83d\ude00","\ud800\ud800\udc00"]`,
	`["\ud800\uZZZZ"]`, `["\ud800\`, `{"a" : [ true , false , null ] }`, " \t\n\r[]\r\n", `[-0,-0.0e-0,1E+2,0.5]`,
	`[01]`, `[1.]`, `[.5]`, `[1e]`, `[-]`, `["\x"]`, "[\"\t\"]", `[tru]`, `[nul]`, `{"a":1,}`, `{,}`, `{"a"}`, `{"a":}`,
	`[1 2]`, `{"a":1 "b":2}`, `"\/\b\f\n\r\t\"\\"`, "\ufeff[]", `{"__proto__":1}`, `[{}]x`, `[]   `, `{"":0}`,
	strings.Repeat("[", 64) + strings.Repeat("]", 64), strings.Repeat("[", 65) + strings.Repeat("]", 65),
	strings.Repeat(`{"a":`, 64) + "0" + strings.Repeat("}", 64), strings.Repeat(`{"a":`, 65) + "0" + strings.Repeat("}", 65),
}

// TestParseDifferential: the scanner and the token reader agree on every seed.
func TestParseDifferential(t *testing.T) {
	for _, s := range differentialSeeds {
		sameAsTokens(t, []byte(s))
	}
}

func sameAsTokens(t *testing.T, b []byte) {
	t.Helper()
	got, gerr := Parse(b)
	want, werr := tokenParse(b)
	if (gerr == nil) != (werr == nil) {
		t.Fatalf("%q: scanner %v, tokens %v", b, gerr, werr)
	}
	if gerr != nil {
		if !errors.Is(gerr, ErrSyntax) {
			t.Fatalf("%q: %v", b, gerr)
		}
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q: scanner %#v, tokens %#v", b, got, want)
	}
}

// FuzzParseDifferential: the scanner reads every text exactly as encoding/json's tokens do (plus the UTF-8 rule and
// the value budget): the same refusals, the same values.
func FuzzParseDifferential(f *testing.F) {
	for _, s := range differentialSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { sameAsTokens(t, b) })
}

// TestAppendEscapes: Append writes strings by the SNP-01 §Event ids rule.
func TestAppendEscapes(t *testing.T) {
	b, err := Append(nil, []any{"\"\\\b\t\n\f\r\x01\x1f\x7f <&>/é", json.Number("-1"), true, nil,
		&Object{Keys: []string{"k"}, Vals: map[string]any{"k": []any{}}}})
	want := `["\"\\\b\t\n\f\r\u0001\u001f` + "\x7f <&>/é" + `",-1,true,null,{"k":[]}]`
	if err != nil || string(b) != want {
		t.Fatalf("%s %v", b, err)
	}
	if _, err := Append(nil, json.Number("1x")); err == nil {
		t.Fatal("an invalid number literal written")
	}
	if _, err := Append(nil, 1); err == nil {
		t.Fatal("a Go int written")
	}
}

func BenchmarkParseValueFlood(b *testing.B) {
	text := []byte(`{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 500_000), ",") + `]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		_, _ = Parse(text)
	}
}

func BenchmarkParseAtBudget(b *testing.B) {
	text := []byte(`{"zz":[` + strings.TrimSuffix(strings.Repeat(`"ab",`, MaxValues-3), ",") + `]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		if _, err := Parse(text); err != nil {
			b.Fatal(err)
		}
	}
}
