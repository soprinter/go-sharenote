package snp02

import (
	"encoding/hex"
	"math/big"
	"sort"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// TestSNP02Identity reproduces vectors/snp02-identity.json: #g discovery, the
// per-share A1 verdict (recomputed H), and COMPUTED standing (dedup by H,
// one-algorithm integer D-sum) — never read from the 10500 event.
func TestSNP02Identity(t *testing.T) {
	var v struct {
		Identities []struct {
			Pubkey string     `json:"pubkey"`
			Tags   [][]string `json:"tags"`
		} `json:"identities"`
		Discovery []struct {
			FilterG       string   `json:"filter_g"`
			ExpectPubkeys []string `json:"expect_pubkeys"`
		} `json:"discovery"`
		StandingAlgorithm string `json:"standing_algorithm"`
		Shares            []struct {
			Signer      string `json:"signer"`
			G           string `json:"g"`
			PreimageHex string `json:"preimage_hex"`
			ContentHex  string `json:"content_hex"`
			HHex        string `json:"H_hex"`
			Expect      string `json:"expect"`
			Note        string `json:"note"`
		} `json:"shares"`
		ExpectedStanding map[string]map[string]struct {
			N     int    `json:"n"`
			DSum  string `json:"d_sum"`
			Label string `json:"label"`
		} `json:"expected_standing"`
	}
	loadVector(t, "snp02-identity.json", &v)

	// Build the Identity events once.
	idents := make([]Identity, len(v.Identities))
	for i, e := range v.Identities {
		ev := &nip01.Event{Kind: snp01.KindIdentity, PubKey: e.Pubkey, Tags: toTags(e.Tags)}
		id, err := ParseIdentity(ev)
		if err != nil {
			t.Fatalf("ParseIdentity %s: %v", e.Pubkey, err)
		}
		if err := id.Validate(); err != nil {
			t.Fatalf("Identity.Validate %s: %v", e.Pubkey, err)
		}
		idents[i] = id
	}

	// #g discovery: the relay predicate is Identity.Works(filter_g).
	for _, d := range v.Discovery {
		var got []string
		for i, id := range idents {
			if id.Works(d.FilterG) {
				got = append(got, v.Identities[i].Pubkey)
			}
		}
		sort.Strings(got)
		want := append([]string(nil), d.ExpectPubkeys...)
		sort.Strings(want)
		if !equalStrings(got, want) {
			t.Fatalf("discovery #g=%s: got %v, want %v", d.FilterG, got, want)
		}
	}

	// Per-share verdict + recomputed H, and accumulate standing per signer for
	// the standing algorithm.
	standingHashes := map[string][]*big.Int{}
	for _, s := range v.Shares {
		ev := &nip01.Event{Kind: snp01.KindSharenote, PubKey: s.Signer}
		if s.PreimageHex != "" {
			ev.Content = s.PreimageHex
		} else {
			ev.Content = s.ContentHex
			ev.Tags = [][]string{{"g", s.G}} // header-class routing
		}
		verdict, h, _ := snp01.EvaluateSharenote(ev)
		if verdict.String() != s.Expect {
			t.Fatalf("share %s verdict = %s, want %s", s.Note, verdict, s.Expect)
		}
		if got := hex.EncodeToString(h); got != s.HHex {
			t.Fatalf("share %s H = %s, want %s", s.Note, got, s.HHex)
		}
		if s.G == v.StandingAlgorithm && verdict == snp01.VerdictAttributed {
			standingHashes[s.Signer] = append(standingHashes[s.Signer], new(big.Int).SetBytes(h))
		}
	}

	// Computed standing matches the vector (dedup by H, integer D-sum, label).
	for pk, perAlg := range v.ExpectedStanding {
		exp := perAlg[v.StandingAlgorithm]
		st := ComputeStanding(standingHashes[pk])
		if st.N != exp.N {
			t.Fatalf("standing %s n = %d, want %d", pk[:8], st.N, exp.N)
		}
		if st.DSum.String() != exp.DSum {
			t.Fatalf("standing %s d_sum = %s, want %s", pk[:8], st.DSum, exp.DSum)
		}
		if st.Label() != exp.Label {
			t.Fatalf("standing %s label = %s, want %s", pk[:8], st.Label(), exp.Label)
		}
	}
}

func toTags(raw [][]string) [][]string {
	tags := make([][]string, len(raw))
	for i, t := range raw {
		tags[i] = append([]string(nil), t...)
	}
	return tags
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestIdentityRoundTrip covers the 10500 build/parse and shape validation.
func TestIdentityRoundTrip(t *testing.T) {
	id := Identity{
		Algorithms: []string{"sha256d", "scrypt-1024"},
		Roles:      []string{"minter", "issuer"},
		Endpoints:  []Endpoint{{URI: "wss://relay.example", Type: "relay"}},
		Addrs:      []Addr{{System: "21", Address: "fc1q0vw9k2m"}},
		Content:    `{"name":"DeltaWorks"}`,
	}
	ev, err := id.Event()
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != snp01.KindIdentity {
		t.Fatalf("kind = %d", ev.Kind)
	}
	got, err := ParseIdentity(ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Algorithms) != 2 || !got.Works("scrypt-1024") || got.Addrs[0].System != "21" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// Non-decimal addr system is rejected; uppercase g is rejected.
	bad := Identity{Addrs: []Addr{{System: "0x15", Address: "a"}}}
	if bad.Validate() == nil {
		t.Fatal("expected non-decimal addr system rejection")
	}
	if _, err := (Identity{Content: "{bad"}).Event(); err == nil {
		t.Fatal("expected invalid-JSON content rejection")
	}
}
