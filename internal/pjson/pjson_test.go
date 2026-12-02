package pjson

import (
	"errors"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// P3 R2 ATT-05: one form per value; a lowerCamel key is an unknown handed to the policy.
func TestDecode(t *testing.T) {
	drop := func(string) error { return nil }
	var seen []string
	collect := func(p string) error { seen = append(seen, p); return nil }
	refuse := func(p string) error { return errors.New(p) }
	good := `{"body":{"received_at":"5","chains":[{"chain":"c","height":"7","state":"STATE_ACCEPTED","delivered":true}]},"sig":"AAE="}`
	var r snp07v1.SubmitReceipt
	if err := Decode([]byte(good), &r, refuse, nil); err != nil || r.GetBody().GetReceivedAt() != 5 || r.GetBody().GetChains()[0].GetHeight() != 7 {
		t.Fatal(err, &r)
	}
	for _, bad := range []string{
		strings.Replace(good, `"5"`, `"+5"`, 1), strings.Replace(good, `"5"`, `"05"`, 1), strings.Replace(good, `"5"`, `5`, 1),
		strings.Replace(good, `"5"`, `"5e0"`, 1), strings.Replace(good, `"5"`, `"-5"`, 1), strings.Replace(good, `"AAE="`, `"AAE"`, 1),
		strings.Replace(good, `"AAE="`, `" AAE="`, 1), strings.Replace(good, `"AAE="`, `"AA\nE="`, 1),
		strings.Replace(good, `"STATE_ACCEPTED"`, `2`, 1), strings.Replace(good, `"STATE_ACCEPTED"`, `"2"`, 1),
		strings.Replace(good, `true`, `"true"`, 1), `{"x":1.5}`, `{"sig":"AAE=","sig":"AAE="}`, good + " {}",
		`{"x":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`,
	} {
		var m snp07v1.SubmitReceipt
		if err := Decode([]byte(bad), &m, drop, nil); err == nil {
			// a quoted enum number is an unknown name: refused only by a strict policy
			if err := Decode([]byte(bad), &m, refuse, nil); err == nil {
				t.Fatalf("accepted %s", bad)
			}
		}
	}
	seen = nil
	var m snp07v1.SubmitReceipt
	if err := Decode([]byte(`{"body":{"receivedAt":"5","x":{}},"note":1}`), &m, collect, nil); err != nil || strings.Join(seen, ",") != "body.receivedAt,body.x,note" {
		t.Fatal(seen, err)
	}
	if m.GetBody().GetReceivedAt() != 0 {
		t.Fatal("a lowerCamel key is no alias")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"body":{"received_at":"5","chains":[{"chain":"c","state":"STATE_ACCEPTED"}]},"sig":"AAE=","tag":"x"}`))
	f.Add([]byte(`{"body":{"receivedAt":5}}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		var m snp07v1.SubmitReceipt
		_ = Decode(b, &m, func(string) error { return nil }, Limits{"sharenote.snp07.v1.ReceiptBody.chains": 3})
	})
}

// P3R3-LAT-01, PAR-01: content is held to the value budget and to UTF-8 before any field is looked at — an ignored
// unknown key holding 500k values, or a string with a stray byte, refuses the whole content even under a policy that
// drops unknowns; the same content at the budget decodes. Strings written back for protojson keep their characters.
func TestDecodeBudgetAndUTF8(t *testing.T) {
	drop := func(string) error { return nil }
	flood := `{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 500_000), ",") + `],"sig":"AAE="}`
	var m snp07v1.SubmitReceipt
	if err := Decode([]byte(flood), &m, drop, nil); !errors.Is(err, ErrContent) {
		t.Fatal(err)
	}
	// {"zz":[…],"sig":…}: the object, the array, its elements and the sig — 65 536 values in all.
	at := `{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 65536-3), ",") + `],"sig":"AAE="}`
	if err := Decode([]byte(at), &m, drop, nil); err != nil || len(m.GetSig()) != 2 {
		t.Fatal(err)
	}
	if err := Decode([]byte(`{"body":{"chains":[{"chain":"c\x80"}]}}`), &m, drop, nil); !errors.Is(err, ErrContent) {
		t.Fatal(err)
	}
	if err := Decode([]byte(`{"body":{"chains":[{"chain":"é\"\\\u0001"}]}}`), &m, drop, nil); err != nil ||
		m.GetBody().GetChains()[0].GetChain() != "é\"\\\x01" {
		t.Fatal(err, &m)
	}
}

// P3R4-LAT-02 (P3F4-8): the message is filled from the parsed tree, with protojson's refusals, list limits counted
// before any entry is read, and a path built only for a refusal or an unknown.
func TestDecodeDirect(t *testing.T) {
	drop := func(string) error { return nil }
	chains := (&snp07v1.ReceiptBody{}).ProtoReflect().Descriptor().Fields().ByName("chains").FullName()
	lim := Limits{chains: 2}
	for name, bad := range map[string]string{
		"two oneof cases":      `{"full":{},"aux_delta":{}}`,
		"uint32 past 2^32 - 1": `{"full":{"version":4294967296}}`,
		"a null list entry":    `{"full":{"coinbase_branch":[null]}}`,
		"a string as a bool":   `{"full":{"clean":"true"}}`,
		"a number as a string": `{"full":{"chain":5}}`,
		"a list as a message":  `{"full":[]}`,
	} {
		var m snp07v1.Template
		if err := Decode([]byte(bad), &m, drop, nil); !errors.Is(err, ErrContent) {
			t.Fatal(name, err)
		}
	}
	var m snp07v1.Template
	if err := Decode([]byte(`{"full":{"version":4294967295,"chain":"c","clean":true},"aux_delta":null}`), &m, drop, nil); err != nil ||
		m.GetFull().GetVersion() != 4294967295 || !m.GetFull().GetClean() {
		t.Fatal(err)
	}
	var r snp07v1.SubmitReceipt
	three := `{"body":{"chains":[{},{},{}]}}`
	if err := Decode([]byte(three), &r, drop, lim); !errors.Is(err, ErrContent) || !strings.Contains(err.Error(), "body.chains") {
		t.Fatal("three chains past a limit of two:", err)
	}
	var seen []string
	if err := Decode([]byte(`{"body":{"chains":[{"x":1},{"state":"STATE_V9"}]}}`), &r, func(p string) error { seen = append(seen, p); return nil }, lim); err != nil ||
		strings.Join(seen, ",") != "body.chains[0].x,body.chains[1].state" {
		t.Fatal(seen, err)
	}
}
