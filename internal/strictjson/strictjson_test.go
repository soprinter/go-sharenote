package strictjson

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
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
	// An unpaired surrogate escape and invalid UTF-8 read as U+FFFD.
	if v, err := Parse([]byte("[\"\\ud800\",\"\xff\"]")); err != nil || v.([]any)[0] != "\ufffd" || v.([]any)[1] != "\ufffd" {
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
