package pjson

import (
	"errors"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// P3 R2 ATT-05: one form per value; a lowerCamel key is an unknown handed to the policy.
func TestDecode(t *testing.T) {
	drop := func(string) error { return nil }
	var seen []string
	collect := func(p string) error { seen = append(seen, p); return nil }
	refuse := func(p string) error { return errors.New(p) }
	good := `{"body":{"received_at":"5","chains":[{"chain":"c","height":"7","state":"STATE_ACCEPTED","delivered":true}]},"sig":"AAE="}`
	var r snp07v1.SubmitReceipt
	if err := Decode([]byte(good), &r, refuse); err != nil || r.GetBody().GetReceivedAt() != 5 || r.GetBody().GetChains()[0].GetHeight() != 7 {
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
		if err := Decode([]byte(bad), &m, drop); err == nil {
			// a quoted enum number is an unknown name: refused only by a strict policy
			if err := Decode([]byte(bad), &m, refuse); err == nil {
				t.Fatalf("accepted %s", bad)
			}
		}
	}
	seen = nil
	var m snp07v1.SubmitReceipt
	if err := Decode([]byte(`{"body":{"receivedAt":"5","x":{}},"note":1}`), &m, collect); err != nil || strings.Join(seen, ",") != "body.receivedAt,body.x,note" {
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
		_ = Decode(b, &m, func(string) error { return nil })
	})
}

// P3R3-LAT-01, PAR-01: content is held to the value budget and to UTF-8 before any field is looked at — an ignored
// unknown key holding 500k values, or a string with a stray byte, refuses the whole content even under a policy that
// drops unknowns; the same content at the budget decodes. Strings written back for protojson keep their characters.
func TestDecodeBudgetAndUTF8(t *testing.T) {
	drop := func(string) error { return nil }
	flood := `{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 500_000), ",") + `],"sig":"AAE="}`
	var m snp07v1.SubmitReceipt
	if err := Decode([]byte(flood), &m, drop); !errors.Is(err, ErrContent) {
		t.Fatal(err)
	}
	// {"zz":[…],"sig":…}: the object, the array, its elements and the sig — 65 536 values in all.
	at := `{"zz":[` + strings.TrimSuffix(strings.Repeat("0,", 65536-3), ",") + `],"sig":"AAE="}`
	if err := Decode([]byte(at), &m, drop); err != nil || len(m.GetSig()) != 2 {
		t.Fatal(err)
	}
	if err := Decode([]byte(`{"body":{"chains":[{"chain":"c\x80"}]}}`), &m, drop); !errors.Is(err, ErrContent) {
		t.Fatal(err)
	}
	if err := Decode([]byte(`{"body":{"chains":[{"chain":"é\"\\\u0001"}]}}`), &m, drop); err != nil ||
		m.GetBody().GetChains()[0].GetChain() != "é\"\\\x01" {
		t.Fatal(err, &m)
	}
}
