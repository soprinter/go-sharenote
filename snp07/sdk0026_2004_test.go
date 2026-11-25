package snp07_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// HASHUB-2004: created_at counts whole seconds, so an event of the second the NSP (re)started in — the start past
// that second's first instant — may have been accepted before the start, whose replay memory is gone: it is
// auth-replayed. Before the fix AuthCheck floored Started and accepted it a second time.
func TestAuthStartSecondIsReplayed(t *testing.T) {
	body := []byte{0x0a, 0x01, 'g'}
	m := snp07v1.Templates_ChainInfo_FullMethodName
	sec := nowT() // a whole second T
	for _, c := range []struct {
		name      string
		started   time.Time
		createdAt time.Time
		replayed  bool
	}{
		{"started at T.4, event of T: may predate the start", sec.Add(400 * time.Millisecond), sec, true},
		{"started at T.999999999, event of T", sec.Add(time.Second - 1), sec, true},
		{"started at T.4, event of T+1: wholly after", sec.Add(400 * time.Millisecond), sec.Add(time.Second), false},
		{"started at exactly T, event of T", sec, sec, false},
		{"started at exactly T, event of T-1", sec, sec.Add(-time.Second), true},
	} {
		now := c.started.Add(500 * time.Millisecond)
		a := snp07.AuthCheck{EndpointURL: endpoint, Started: c.started, Now: func() time.Time { return now },
			Replay: snp07.NewReplayGuard(0, nil)}
		ev := snp07.AuthEvent(endpoint, m, body, c.createdAt)
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		_, r := a.Verify(ev, m, body)
		switch {
		case c.replayed && (r == nil || r.Code != snp07.CodeAuthReplayed):
			t.Errorf("%s: %v, want auth-replayed", c.name, r)
		case !c.replayed && r != nil:
			t.Errorf("%s: %v, want accepted", c.name, r)
		}
	}
}

// GO-SHARENOTE-0026: the exported pair rules (Backs, LaterOf, StillHeld) — what a client judging its own kept receipts
// calls instead of mirroring them — walked through the block-report vectors: every valid withheld report with a
// later_receipt pairs and backs, its still_held is StillHeld's; every report refused for the later receipt's pair
// rules (too soon, before, another submission, group, submitter or receipt key) does not pair.
func TestPairRulesAreTheVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectors.Dir(), "snp07.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Reports []struct {
			Case  string `json:"case"`
			Input struct {
				Event *struct {
					Content string `json:"content"`
				} `json:"event"`
			} `json:"input"`
			Expect json.RawMessage `json:"expect"`
		} `json:"reports"`
	}
	type expect struct {
		Valid  bool   `json:"valid"`
		Why    string `json:"why"`
		Claims []struct {
			Chain     string `json:"chain"`
			Claim     string `json:"claim"`
			StillHeld bool   `json:"still_held"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	result := func(r *snp07v1.SubmitReceipt, chain string) *snp07v1.ChainResult {
		for _, c := range r.GetBody().GetChains() {
			if c.GetChain() == chain {
				return c
			}
		}
		t.Fatalf("no result for %s", chain)
		return nil
	}
	pairRule := []string{"4 999 ms", "before the first", "another submission", "another group", "another submitter", "another endpoint's key"}
	valid, refused := 0, 0
	for _, c := range f.Reports {
		if c.Input.Event == nil || !strings.Contains(c.Input.Event.Content, "later_receipt") {
			continue
		}
		var e expect
		if json.Unmarshal(c.Expect, &e) != nil {
			continue // a judge case: not one report's verification
		}
		var rep snp07v1.BlockReport
		if protojson.Unmarshal([]byte(c.Input.Event.Content), &rep) != nil {
			continue // a content refused before any pair rule (signed bytes)
		}
		pairs := snp07.LaterOf(rep.GetReceipt().GetBody(), rep.GetLaterReceipt().GetBody())
		switch {
		case e.Valid:
			for _, cl := range e.Claims {
				if cl.Claim != snp07.ClaimWithheld {
					continue
				}
				r, l := result(rep.GetReceipt(), cl.Chain), result(rep.GetLaterReceipt(), cl.Chain)
				if !pairs || !snp07.Backs(r, snp07.ClaimWithheld) || snp07.StillHeld(l) != cl.StillHeld {
					t.Errorf("%s: pairs %v, backs %v, still held %v; the vector's still_held %v", c.Case, pairs,
						snp07.Backs(r, snp07.ClaimWithheld), snp07.StillHeld(l), cl.StillHeld)
				}
				valid++
			}
		case e.Why == "report" && containsAnyOf(c.Case, pairRule):
			if pairs {
				t.Errorf("%s: refused by the vectors, paired by LaterOf", c.Case)
			}
			refused++
		}
	}
	if valid < 3 || refused < 6 {
		t.Fatalf("the walk saw %d valid withheld claims and %d refused pairs: it misses the cases", valid, refused)
	}
}

func containsAnyOf(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
