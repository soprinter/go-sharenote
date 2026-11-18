package snp03

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// UX-01: every reason code has a sentence, the codes are distinct, and errors.Is matches by code.
func TestReasonCodes(t *testing.T) {
	why := []string{WhyAbsent, WhyIDRepeated, WhyMalformed, WhyID, WhyCapability, WhyModel, WhyPricing, WhyParent,
		WhyAlgorithm, WhyAux, WhyFeeEntries, WhyParentFee, WhyPPM, WhyFeeScript, WhyPrice, WhyPayment, WhyNoEndpoint, WhyGroupIDTaken,
		WhyReceiptKeyShared}
	ask := []string{AskOldUnusable, AskRemoved, AskUnknown, AskUnusable, AskHigherFee, AskPricing, AskPriceUnit, AskHigherPrice,
		AskChanged, AskScript, AskEndpoints, AskCapabilities, AskPayment}
	for _, set := range []struct {
		codes []string
		text  func(string) string
	}{{why, UnusableText}, {ask, AskText}} {
		seen := map[string]bool{}
		for _, c := range set.codes {
			if seen[c] || set.text(c) == "" || strings.ToLower(c) != c || strings.Contains(c, " ") {
				t.Errorf("code %q: repeated, without text or not kebab-case", c)
			}
			seen[c] = true
		}
	}
	err := error(&UnusableError{Group: "g", Code: WhyPrice})
	if !errors.Is(err, ErrUnusable) || errors.Is(err, ErrGroupIDTaken) || !errors.Is(err, &UnusableError{Code: WhyPrice}) {
		t.Fatal("UnusableError.Is by code")
	}
	if a := error(&AskError{Code: AskScript}); !errors.Is(a, ErrAsk) || errors.Is(a, &AskError{Code: AskPayment}) {
		t.Fatal("AskError.Is by code")
	}
	if AskText("nope") != "" || UnusableText("nope") != "" {
		t.Fatal("an unknown code has no text")
	}
}

// EXT-07: the capability grammar, case-sensitive, nothing trimmed.
func TestIsCapability(t *testing.T) {
	for s, ok := range map[string]bool{
		"snp07.client-tree": true, "snp03.a": true, "snp99.a" + strings.Repeat("b", 31): true,
		"snp99.a" + strings.Repeat("b", 32): false, "SNP07.client-tree": false, "snp07.Client": false, " snp07.x": false,
		"snp07.x ": false, "snp7.x": false, "snp07.": false, "snp07.-x": false, "snp07.1x": false, "snp07.x_y": false,
		"snp07.x\ufeff": false, "\ufeffsnp07.x": false, "snp07..x": false, "": false,
	} {
		if IsCapability(s) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
}

// EXT-07: a reader that knows a capability still refuses a required list of more than MaxCapabilities, and a name
// outside the grammar is unknown even when listed by the reader.
func TestCapabilityBound(t *testing.T) {
	r := DefaultReader()
	for i := range MaxCapabilities + 1 {
		r.Capabilities = append(r.Capabilities, fmt.Sprintf("snp07.c%d", i))
	}
	for _, c := range []struct {
		n    int
		want bool
	}{{MaxCapabilities, true}, {MaxCapabilities + 1, false}} {
		terms := sampleTerms()
		terms.Groups[0].RequiredCapabilities = r.Capabilities[:c.n]
		ev, err := BuildNSP(sk(nspSK), "main", terms, 1)
		if err != nil {
			t.Fatal(err)
		}
		n := parseOK(t, &ev)
		_, err = n.Usable("scrypt-main", r)
		if (err == nil) != c.want || (err != nil && !errors.Is(err, &UnusableError{Code: WhyCapability})) {
			t.Errorf("%d required: %v", c.n, err)
		}
	}
	bad := &Reader{Registry: r.Registry, Capabilities: []string{"SNP07.x"}}
	terms := sampleTerms()
	terms.RequiredCapabilities = []string{"SNP07.x"}
	ev, _ := BuildNSP(sk(nspSK), "main", terms, 1)
	n := parseOK(t, &ev)
	if _, err := n.Usable("scrypt-main", bad); !errors.Is(err, &UnusableError{Code: WhyCapability}) {
		t.Fatalf("a malformed name a reader lists is still unknown: %v", err)
	}
}

// MON-03: an hourly price of 2^64 - 1 msat is usable, 2^64 is not (a downgrade attack on the carry field).
func TestPriceBound(t *testing.T) {
	for v, ok := range map[string]bool{"18446744073709551615": true, "18446744073709551616": false, strings.Repeat("9", 40): false, "1": true} {
		terms := sampleTerms()
		terms.Groups[0].GetService().GetHourly().Price.Value = v
		ev, err := BuildNSP(sk(nspSK), "main", terms, 1)
		if err != nil {
			t.Fatal(err)
		}
		n := parseOK(t, &ev)
		u, err := n.Usable("scrypt-main", DefaultReader())
		if (err == nil) != ok || (!ok && !errors.Is(err, &UnusableError{Code: WhyPrice})) {
			t.Errorf("price %s: %v", v, err)
		}
		if ok && u.Price.Value().String() != v {
			t.Errorf("price %s read as %s", v, u.Price.Value())
		}
	}
}

// P3F-6 attack: an unknown top-level key can neither break a v1 reader (every group stays as it was) nor change
// what AutoAccept compares, whatever value it carries.
func TestTopLevelUnknownNeverCompared(t *testing.T) {
	old := parseOK(t, ptr(sampleNSPEvent(t, 1)))
	for _, v := range []string{`{}`, `[1,2]`, `"x"`, `null`, `{"groups":[]}`, `{"required_capabilities":["snp07.client-tree"]}`} {
		content := strings.Replace(old.Content, `{"groups"`, `{"future":`+v+`,"groups"`, 1)
		ev := signContent(t, "main", content, 2)
		n := parseOK(t, &ev)
		if err := AutoAccept(&old, &n, "scrypt-main", DefaultReader()); err != nil {
			t.Errorf("%s: %v", v, err)
		}
		if len(n.Unknowns) != 1 || n.Unknowns[0].Path != "future" {
			t.Errorf("%s: unknowns %v", v, n.Unknowns)
		}
	}
}

func ptr[T any](v T) *T { return &v }
