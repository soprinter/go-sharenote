package snp05

import (
	"math/big"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// TestTelemetry20500Vector reproduces vectors/telemetry-20500.json: the
// self-describing tag codec, omit-rej-when-zero, the unit-rate sum equalling the
// declared total, a colon-safe ua: value, and ignore-unknown.
func TestTelemetry20500Vector(t *testing.T) {
	var v struct {
		Event struct {
			Kind    int        `json:"kind"`
			Content string     `json:"content"`
			Tags    [][]string `json:"tags"`
		} `json:"event"`
		Expect struct {
			G           string `json:"g"`
			HasTotal    bool   `json:"has_total"`
			TotalRate   string `json:"total_rate"`
			TotalMSN    string `json:"total_msn"`
			UnitRateSum string `json:"unit_rate_sum"`
			RejOmitZero bool   `json:"rej_omitted_is_zero"`
			Units       []struct {
				ID   string `json:"id"`
				Rate string `json:"rate"`
				MSN  string `json:"msn"`
				N    string `json:"n"`
				Rej  string `json:"rej"`
				Last string `json:"last"`
				UA   string `json:"ua"`
			} `json:"units"`
		} `json:"expect"`
		Tolerance struct {
			Tags        [][]string `json:"tags"`
			ExpectUnits []struct {
				ID      string            `json:"id"`
				Rate    string            `json:"rate"`
				UA      string            `json:"ua"`
				Unknown map[string]string `json:"unknown"`
			} `json:"expect_units"`
		} `json:"tolerance"`
	}
	loadVector(t, "telemetry-20500.json", &v)

	ev := &nip01.Event{Kind: v.Event.Kind, Content: v.Event.Content, Tags: toTags(v.Event.Tags)}
	tel, err := ParseTelemetry(ev)
	if err != nil {
		t.Fatal(err)
	}
	if tel.Algorithm != v.Expect.G || tel.HasTotal != v.Expect.HasTotal ||
		tel.TotalRate != v.Expect.TotalRate || tel.TotalMSN != v.Expect.TotalMSN {
		t.Fatalf("header mismatch: %+v", tel)
	}
	if len(tel.Units) != len(v.Expect.Units) {
		t.Fatalf("units = %d, want %d", len(tel.Units), len(v.Expect.Units))
	}
	rateSum := new(big.Int)
	for i, want := range v.Expect.Units {
		u := tel.Units[i]
		if u.ID != want.ID || u.Rate != want.Rate || u.MSN != want.MSN || u.N != want.N ||
			u.Rej != want.Rej || u.Last != want.Last || u.UA != want.UA {
			t.Fatalf("unit %d mismatch: got %+v want %+v", i, u, want)
		}
		r, _ := new(big.Int).SetString(u.Rate, 10)
		rateSum.Add(rateSum, r)
	}
	// unit-02's rej is omitted → "" (read as zero).
	if tel.Units[1].Rej != "" || !v.Expect.RejOmitZero {
		t.Fatalf("unit-02 rej = %q, want omitted/zero", tel.Units[1].Rej)
	}
	// Σ unit rate == declared total (big-integer, exact).
	if rateSum.String() != v.Expect.UnitRateSum || rateSum.String() != v.Expect.TotalRate {
		t.Fatalf("unit rate sum = %s, want %s", rateSum, v.Expect.UnitRateSum)
	}

	// Tolerance: unknown sub-fields → Unknown map, colon-safe ua:, unknown tag
	// ignored.
	tolEv := &nip01.Event{Kind: snp01.KindTelemetry, Tags: toTags(v.Tolerance.Tags)}
	tol, err := ParseTelemetry(tolEv)
	if err != nil {
		t.Fatal(err)
	}
	if len(tol.Units) != 1 {
		t.Fatalf("tolerance units = %d, want 1", len(tol.Units))
	}
	wu := v.Tolerance.ExpectUnits[0]
	gu := tol.Units[0]
	if gu.ID != wu.ID || gu.Rate != wu.Rate || gu.UA != wu.UA {
		t.Fatalf("tolerance unit mismatch: %+v", gu)
	}
	for k, want := range wu.Unknown {
		if gu.Unknown[k] != want {
			t.Fatalf("tolerance unknown[%s] = %q, want %q", k, gu.Unknown[k], want)
		}
	}
	if len(gu.Unknown) != len(wu.Unknown) {
		t.Fatalf("tolerance unknown = %v, want %v", gu.Unknown, wu.Unknown)
	}
}

// TestTelemetryBuildRoundTrip covers the builder's omit-when-zero and sub-field
// grammar, then a parse round-trip.
func TestTelemetryBuildRoundTrip(t *testing.T) {
	tel := Telemetry{
		Algorithm: "sha256d",
		HasTotal:  true,
		TotalRate: "480000000000",
		TotalMSN:  "34z10",
		Units: []Unit{
			{ID: "unit-01", Rate: "240000000000", MSN: "34z12", N: "1842", Rej: "3", Last: "1743638400", UA: "prover/2.0.0"},
			{ID: "unit-02", Rate: "240000000000", MSN: "34z08", N: "1790", Last: "1743638399", UA: "prover/2.0.0"},
		},
	}
	ev, err := tel.Event()
	if err != nil {
		t.Fatal(err)
	}
	if ev.Content != "" {
		t.Fatal("telemetry content must be empty")
	}
	// unit-02 has no rej → the built tag omits rej:.
	u2 := findTag(ev.Tags, "unit")
	_ = u2
	for _, tag := range findAllTags(ev.Tags, "unit") {
		if len(tag) > 1 && tag[1] == "unit-02" {
			for _, el := range tag[2:] {
				if el == "rej:0" || el == "rej:" {
					t.Fatalf("zero rej must be omitted, got %q", el)
				}
			}
		}
	}
	got, err := ParseTelemetry(ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got.Units[1].Rej != "" {
		t.Fatalf("unit-02 rej round-trip = %q, want empty", got.Units[1].Rej)
	}
}
