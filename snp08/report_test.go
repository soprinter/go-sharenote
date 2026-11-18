package snp08

import (
	"errors"
	"math/big"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/types"
)

var eID = strings.Repeat("e", 64)

func ownerTags(extra ...[]string) [][]string {
	return append([][]string{{"e", eID}, {"state", "mining", "1731000000"}, {"work", "ask"}, {"d", dA}, {"queue", "1"},
		{"rate", "scrypt-aux", "3000"}, {"workers", "2"},
		{"worker", "w1", "scrypt-aux", "1000", "1731000100"}, {"since", "w1", "1731000000"}, {"shares", "w1", "10", "1", "0"},
		{"reject", "w1", "low-diff", "1"}, {"diff", "w1", "12z00"},
		{"worker", "w2", "scrypt-aux", "2000", "1731000101"}}, extra...)
}

func guestTags(extra ...[]string) [][]string {
	return append([][]string{{"e", eID}, {"state", "standby", "1731000000"}, {"rate", "scrypt-aux", "1000"}, {"workers", "1"},
		{"worker", "asic1", "scrypt-aux", "1000", "1731000100"},
		{"balance", offA, "chain-sat", "flokicoin", "1000", "400", "600", "no-pay-address"},
		{"balance", offA, "lightning-msat", "", "5000", "5000", "0"},
		{"found", "dogecoin", dA, "pending"}}, extra...)
}

func report(tags [][]string) *nip01.Event {
	return &nip01.Event{Kind: KindReport, PubKey: bob, CreatedAt: 1, Tags: tags}
}

func without(tags [][]string, name string) [][]string {
	return slices.DeleteFunc(slices.Clone(tags), func(t []string) bool { return t[0] == name })
}

func TestParseReportOwner(t *testing.T) {
	rp, err := ParseReport(report(ownerTags()), ScopeOwner)
	if err != nil {
		t.Fatal(err)
	}
	w := rp.Workers[0]
	if rp.State != StateMining || rp.Since != 1731000000 || rp.Work != WorkAsk || rp.D != dA || rp.Queue != 1 || rp.Count != 2 ||
		len(rp.Workers) != 2 || w.Since != 1731000000 || *w.Shares != (Shares{10, 1, 0}) || len(w.Rejects) != 1 ||
		w.Diff.String() != "12z00" || rp.Workers[1].Shares != nil || len(rp.Skipped) != 0 {
		t.Fatalf("%+v", rp)
	}
	// The same report read by a guest: it carries what a guest never sees.
	if _, err := ParseReport(report(ownerTags()), ScopeGuest); !errors.Is(err, ErrReport) {
		t.Fatal("a guest took an owner's report")
	}
}

func TestParseReportGuest(t *testing.T) {
	rp, err := ParseReport(report(guestTags()), ScopeGuest)
	if err != nil {
		t.Fatal(err)
	}
	if rp.State != StateStandby || rp.Work != "" || len(rp.Balances) != 2 || len(rp.Found) != 1 || rp.Found[0].Chain != types.Dogecoin {
		t.Fatalf("%+v", rp)
	}
	b := rp.Balances[0]
	if b.Unit != types.UnitChainSat || b.Chain != types.Flokicoin || b.Unpaid.Int64() != 600 || !slices.Equal(b.Flags, []Flag{FlagNoPayAddress}) {
		t.Fatalf("%+v", b)
	}
	earned, _, unpaid, err := b.Amounts()
	if err != nil || earned.String() != "1000 sat of flokicoin" || unpaid.String() != "600 sat of flokicoin" {
		t.Fatal(earned, unpaid, err)
	}
	// Money tags never mix: the two balances are of different units, and adding them is refused.
	e2, _, _, _ := rp.Balances[1].Amounts()
	if _, err := earned.Add(e2); !errors.Is(err, types.ErrAmountMixed) {
		t.Fatal("added sat of flokicoin to Lightning msat")
	}
	// An owner reading a guest-shaped report: work and queue are missing, balances not its.
	if _, err := ParseReport(report(guestTags()), ScopeOwner); !errors.Is(err, ErrReport) {
		t.Fatal("an owner took a guest's report")
	}
}

// TestParseReportRules: every rule of a report, normal and broken, for its scope.
func TestParseReportRules(t *testing.T) {
	big64 := strings.Repeat("9", 80)
	for _, c := range []struct {
		name  string
		scope Scope
		tags  [][]string
		valid bool
	}{
		{"owner", ScopeOwner, ownerTags(), true},
		{"guest", ScopeGuest, guestTags(), true},
		// state: exactly one, a known value with a number since.
		{"no state", ScopeOwner, without(ownerTags(), "state"), false},
		{"two states: mining and standby (spoofing)", ScopeOwner, ownerTags([]string{"state", "standby", "1"}), false},
		{"state without since", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "mining"}), false},
		{"state since -1", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "mining", "-1"}), false},
		{"state since 2^53", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "mining", "9007199254740992"}), false},
		{"state since 2^53-1", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "mining", "9007199254740991"}), true},
		{"state unknown value: skipped, report kept", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "paused", "x"}), true},
		{"state with a trailing element", ScopeOwner, append(without(ownerTags(), "state"), []string{"state", "mining", "1", "extra"}), true},
		{"legacy mining tag only", ScopeOwner, append(without(without(ownerTags(), "state"), "work"), []string{"mining", "ask"}), false},
		// work, d, queue: owners only.
		{"owner without work", ScopeOwner, without(ownerTags(), "work"), false},
		{"owner two works", ScopeOwner, ownerTags([]string{"work", "usual"}), false},
		{"owner work unknown value: skipped", ScopeOwner, append(without(ownerTags(), "work"), []string{"work", "lease"}), true},
		{"owner d with work usual (spoofing an ask)", ScopeOwner, append(without(ownerTags(), "work"), []string{"work", "usual"}), false},
		{"owner d not hex", ScopeOwner, append(without(ownerTags(), "d"), []string{"d", "x"}), false},
		{"owner two d", ScopeOwner, ownerTags([]string{"d", dA}), false},
		{"owner without queue", ScopeOwner, without(ownerTags(), "queue"), false},
		{"owner with a balance", ScopeOwner, ownerTags([]string{"balance", offA, "lightning-msat", "", "1", "0", "1"}), false},
		{"owner with an unknown-unit balance", ScopeOwner, ownerTags([]string{"balance", offA, "token", "", "1", "0", "1"}), false},
		{"guest with work", ScopeGuest, guestTags([]string{"work", "usual"}), false},
		{"guest with d", ScopeGuest, guestTags([]string{"d", dA}), false},
		{"guest with queue", ScopeGuest, guestTags([]string{"queue", "0"}), false},
		{"guest with an unknown work value", ScopeGuest, guestTags([]string{"work", "lease"}), false},
		// workers and per-worker tags.
		{"workers count off", ScopeOwner, append(without(ownerTags(), "workers"), []string{"workers", "3"}), false},
		{"two workers of one name", ScopeOwner, ownerTags([]string{"worker", "w1", "scrypt-aux", "1", "1"}), false},
		{"since for a worker not listed (spoofing)", ScopeOwner, ownerTags([]string{"since", "w9", "1"}), false},
		{"shares for a worker not listed", ScopeOwner, ownerTags([]string{"shares", "w9", "1", "1", "1"}), false},
		{"diff for a worker not listed", ScopeOwner, ownerTags([]string{"diff", "w9", "12z00"}), false},
		{"reject for a worker not listed", ScopeOwner, ownerTags([]string{"reject", "w9", "stale", "1"}), false},
		{"two since for one worker", ScopeOwner, ownerTags([]string{"since", "w1", "2"}), false},
		{"two shares for one worker", ScopeOwner, ownerTags([]string{"shares", "w1", "1", "1", "1"}), false},
		{"two diff for one worker", ScopeOwner, ownerTags([]string{"diff", "w1", "13z00"}), false},
		{"reject twice for one reason", ScopeOwner, ownerTags([]string{"reject", "w1", "low-diff", "3"}), false},
		{"reject another reason", ScopeOwner, ownerTags([]string{"reject", "w1", "stale", "3"}), true},
		{"reject reason outside a-z0-9-: skipped", ScopeOwner, ownerTags([]string{"reject", "w1", "Low Diff", "3"}), true},
		{"reject count not a number", ScopeOwner, ownerTags([]string{"reject", "w2", "stale", "01"}), false},
		{"shares not numbers", ScopeOwner, ownerTags([]string{"shares", "w2", "1", "-1", "0"}), false},
		{"shares missing stale", ScopeOwner, ownerTags([]string{"shares", "w2", "1", "1"}), false},
		{"diff not a Z-bit", ScopeOwner, ownerTags([]string{"diff", "w2", "twelve"}), false},
		{"since 2^53", ScopeOwner, ownerTags([]string{"since", "w2", "9007199254740992"}), false},
		// P3F11-1 (SNP-01 §Decimals): a rate at most 20 digits, an amount at most 40, refused by length.
		{"worker rate of 20 digits", ScopeOwner, append(without(ownerTags(), "rate"), []string{"rate", "scrypt-aux", strings.Repeat("9", 20)}), true},
		{"worker rate of 21 digits", ScopeOwner, append(without(ownerTags(), "rate"), []string{"rate", "scrypt-aux", "1" + strings.Repeat("0", 20)}), false},
		{"worker rate of 4400 digits", ScopeOwner, append(without(ownerTags(), "rate"), []string{"rate", "scrypt-aux", "1" + strings.Repeat("0", 4399)}), false},
		// balance: known units, ChainId rules, unpaid = earned - paid, flags.
		{"balance unknown unit: skipped, not summed", ScopeGuest, guestTags([]string{"balance", offA, "chain-wei", "flokicoin", "1", "0", "1"}), true},
		{"balance unknown flag: skipped", ScopeGuest, guestTags([]string{"balance", offA, "chain-msat", "flokicoin", "1", "0", "1", "frozen"}), true},
		{"balance lightning-msat naming a chain (mixing units)", ScopeGuest, guestTags([]string{"balance", offA, "lightning-msat", "flokicoin", "1", "0", "1"}), false},
		{"balance chain-sat without a chain", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "", "1", "0", "1"}), false},
		{"balance chain-msat with a bad ChainId", ScopeGuest, guestTags([]string{"balance", offA, "chain-msat", "Floki", "1", "0", "1"}), false},
		{"balance two of one unit and chain", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "flokicoin", "1", "0", "1"}), false},
		{"balance same unit, another chain", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0", "1"}), true},
		{"balance chain-sat and chain-msat of one chain", ScopeGuest, guestTags([]string{"balance", offA, "chain-msat", "flokicoin", "1", "0", "1"}), true},
		{"balance unpaid not earned less paid", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "10", "4", "5"}), false},
		{"balance paid over earned", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "2", "0"}), false},
		{"balance amounts of 40 digits", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", strings.Repeat("9", 40), strings.Repeat("9", 40), "0"}), true},
		{"balance amounts of 41 digits", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", big64[:41], big64[:41], "0"}), false},
		{"balance amounts of 4400 digits", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", strings.Repeat("9", 4400), strings.Repeat("9", 4400), "0"}), false},
		{"balance a negative amount", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "-1", "0", "-1"}), false},
		{"balance a leading zero", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "01", "0", "01"}), false},
		{"balance both flags", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0", "1", "no-pay-address", "cap-reached"}), true},
		{"balance a flag twice", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0", "1", "no-pay-address", "no-pay-address"}), false},
		{"balance a second offer of one unit and chain", ScopeGuest, guestTags([]string{"balance", strings.Repeat("bf", 32), "chain-sat", "flokicoin", "1", "0", "1"}), true},
		{"balance below-min", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0", "1", "below-min"}), true},
		{"balance held is not a flag: skipped", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0", "1", "held"}), true},
		{"balance without its offer", ScopeGuest, guestTags([]string{"balance", "chain-sat", "dogecoin", "1", "0", "1"}), false},
		{"balance an upper-case offer", ScopeGuest, guestTags([]string{"balance", strings.ToUpper(offA), "chain-sat", "dogecoin", "1", "0", "1"}), false},
		{"balance a short offer with an unknown unit", ScopeGuest, guestTags([]string{"balance", "af", "token", "", "1", "0", "1"}), false},
		{"balance too short", ScopeGuest, guestTags([]string{"balance", offA, "chain-sat", "dogecoin", "1", "0"}), false},
		// found: ChainId, hash, lowercase state.
		{"found unknown state: skipped", ScopeGuest, guestTags([]string{"found", "flokicoin", dA, "confirmed"}), true},
		{"found uppercase state: skipped", ScopeGuest, guestTags([]string{"found", "flokicoin", dA, "PENDING"}), true},
		{"found bad ChainId", ScopeGuest, guestTags([]string{"found", "Dogecoin", dA, "pending"}), false},
		{"found hash uppercase", ScopeGuest, guestTags([]string{"found", "flokicoin", strings.ToUpper(dA), "pending"}), false},
		{"found the same block twice", ScopeGuest, guestTags([]string{"found", "dogecoin", dA, "accepted"}), false},
		{"found in an owner's report", ScopeOwner, ownerTags([]string{"found", "flokicoin", dA, "matured"}), true},
		// extension: unknown tags skipped.
		{"unknown tag", ScopeOwner, ownerTags([]string{"temperature", "w1", "71"}), true},
		{"empty tag", ScopeOwner, ownerTags([]string{}), true},
		{"no e", ScopeOwner, without(ownerTags(), "e"), false},
		{"part 1 of 2 with a count over the listed", ScopeOwner, append(without(ownerTags(), "workers"), []string{"workers", "5"}, []string{"part", "1", "2"}), true},
		{"part 0 of 2", ScopeOwner, ownerTags([]string{"part", "0", "2"}), false},
	} {
		_, err := ParseReport(report(c.tags), c.scope)
		if (err == nil) != c.valid {
			t.Errorf("%s: %v, want valid %v", c.name, err, c.valid)
		}
		if err != nil && !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v does not wrap ErrReport", c.name, err)
		}
	}
	if _, err := ParseReport(report(ownerTags()), 0); !errors.Is(err, ErrReport) {
		t.Fatal("no scope")
	}
	if _, err := ParseReport(&nip01.Event{Kind: KindAsk}, ScopeOwner); !errors.Is(err, ErrKind) {
		t.Fatal("kind")
	}
}

// TestReportExtensionSkipped: skipped tags are kept for display, and none of them reaches the parsed fields — an
// unknown unit is never summed with a known one.
func TestReportExtensionSkipped(t *testing.T) {
	tags := guestTags([]string{"balance", offA, "chain-wei", "flokicoin", "999", "0", "999"}, []string{"balance", offA, "chain-msat", "dogecoin", "7", "0", "7", "frozen"},
		[]string{"found", "flokicoin", dA, "confirmed"}, []string{"gpu", "x"})
	tags = append(without(tags, "state"), []string{"state", "paused", "1"})
	rp, err := ParseReport(report(tags), ScopeGuest)
	if err != nil {
		t.Fatal(err)
	}
	if rp.State != "" || len(rp.Balances) != 2 || len(rp.Found) != 1 || len(rp.Skipped) != 5 {
		t.Fatalf("%+v", rp)
	}
	sum := map[types.Tag]*big.Int{}
	for _, b := range rp.Balances {
		if sum[b.Tag()] == nil {
			sum[b.Tag()] = new(big.Int)
		}
		sum[b.Tag()].Add(sum[b.Tag()], b.Earned)
	}
	if len(sum) != 2 || sum[types.Tag{Unit: types.UnitChainSat, Chain: types.Flokicoin}].Int64() != 1000 {
		t.Fatal(sum)
	}
}

func TestReportGuestWorkerBound(t *testing.T) {
	tags := [][]string{{"e", eID}, {"state", "mining", "1"}}
	for i := range MaxGuestWorkers + 1 {
		tags = append(tags, []string{"worker", "w" + strconv.Itoa(i), "scrypt-aux", "1", "1"})
	}
	at := func(n int) [][]string {
		return append(slices.Clone(tags[:2+n]), []string{"workers", strconv.Itoa(n)})
	}
	if _, err := ParseReport(report(at(MaxGuestWorkers)), ScopeGuest); err != nil {
		t.Fatal("256 workers:", err)
	}
	if _, err := ParseReport(report(at(MaxGuestWorkers+1)), ScopeGuest); !errors.Is(err, ErrReport) {
		t.Fatal("257 workers in a guest's report")
	}
	if _, err := ParseReport(report(append(at(MaxGuestWorkers+1), []string{"work", "usual"}, []string{"queue", "0"})), ScopeOwner); err != nil {
		t.Fatal("an owner's report has no worker bound:", err)
	}
	// Split: a guest's count across parts is bounded too.
	split := append(slices.Clone(tags[:3]), []string{"workers", "257"}, []string{"part", "1", "2"})
	if _, err := ParseReport(report(split), ScopeGuest); !errors.Is(err, ErrReport) {
		t.Fatal("257 workers across parts")
	}
}

func sampleReport(r *rand.Rand, scope Scope) Report {
	rp := Report{Scope: scope, E: eID, State: []RigState{StateMining, StateStandby}[r.IntN(2)], Since: r.Int64N(evt.MaxNumber)}
	if scope == ScopeOwner {
		rp.Work, rp.Queue = []Work{WorkAsk, WorkUsual}[r.IntN(2)], r.IntN(10)
		if rp.Work == WorkAsk && r.IntN(2) == 0 {
			rp.D = dA
		}
	}
	n := r.IntN(40)
	total := new(big.Int)
	for i := range n {
		w := Worker{Name: "w" + strconv.Itoa(i), Algorithm: "scrypt-aux", Rate: big.NewInt(r.Int64N(1 << 40)), LastShare: r.Int64N(evt.MaxNumber)}
		total.Add(total, w.Rate)
		if r.IntN(2) == 0 {
			w.Since = 1 + r.Int64N(1000)
		}
		if r.IntN(2) == 0 {
			w.Shares = &Shares{r.Uint64N(100), r.Uint64N(100), r.Uint64N(100)}
		}
		if r.IntN(2) == 0 {
			w.Rejects = []Reject{{"low-diff", r.Uint64N(9)}, {"stale", r.Uint64N(9)}}
		}
		if r.IntN(2) == 0 {
			z := snp01.MustParseZBit("12z00")
			w.Diff = &z
		}
		rp.Workers = append(rp.Workers, w)
	}
	rp.Count = n
	if n > 0 {
		rp.Rates = []AlgorithmRate{{"scrypt-aux", total}}
	}
	if scope == ScopeGuest {
		e := big.NewInt(r.Int64N(1 << 50))
		p := new(big.Int).Rsh(e, 1)
		rp.Balances = []Balance{{Offer: offA, Unit: types.UnitChainMsat, Chain: types.FlokicoinRegtest, Earned: e, Paid: p, Unpaid: new(big.Int).Sub(e, p),
			Flags: []Flag{FlagCapReached}}}
	}
	for i := range r.IntN(5) {
		rp.Found = append(rp.Found, FoundBlock{Chain: types.DogecoinRegtest, Hash: strings.Repeat(strconv.Itoa(i), 64), State: BlockAccepted})
	}
	return rp
}

// TestReportRoundTripProperty: random reports of both scopes, whole and split at random sizes, read back the same —
// every part within its size, every worker's tags in its part, the parts' workers and blocks adding up.
func TestReportRoundTripProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 1730))
	for i := range 300 {
		scope := []Scope{ScopeOwner, ScopeGuest}[i%2]
		rp := sampleReport(r, scope)
		limit := 0
		if i%3 != 0 {
			limit = 1500 + r.IntN(3000)
		}
		parts, err := rp.Rumors(alice, 5, limit)
		if err != nil {
			t.Fatal(err)
		}
		var workers []Worker
		var found []FoundBlock
		for k, p := range parts {
			if limit > 0 && evt.RumorSize(&p) > limit {
				t.Fatalf("part %d of %d bytes over %d", k, evt.RumorSize(&p), limit)
			}
			back, err := ParseReport(&p, scope)
			if err != nil {
				t.Fatalf("case %d part %d: %v", i, k, err)
			}
			if len(parts) > 1 && (back.Part != k+1 || back.Parts != len(parts)) || back.Count != len(rp.Workers) ||
				back.State != rp.State || back.Since != rp.Since || back.Work != rp.Work || back.D != rp.D || len(back.Balances) != len(rp.Balances) {
				t.Fatalf("case %d part %d: %+v", i, k, back)
			}
			workers = append(workers, back.Workers...)
			found = append(found, back.Found...)
		}
		if len(workers) != len(rp.Workers) || len(found) != len(rp.Found) {
			t.Fatalf("case %d: %d workers, %d blocks", i, len(workers), len(found))
		}
		for k, w := range workers {
			o := rp.Workers[k]
			if w.Name != o.Name || w.Rate.Cmp(o.Rate) != 0 || w.Since != o.Since || (w.Shares == nil) != (o.Shares == nil) ||
				len(w.Rejects) != len(o.Rejects) || (w.Diff == nil) != (o.Diff == nil) {
				t.Fatalf("case %d worker %d: %+v, want %+v", i, k, w, o)
			}
		}
	}
}

func TestReportCheck(t *testing.T) {
	ok := func() Report { return sampleReport(rand.New(rand.NewPCG(1, 2)), ScopeGuest) }
	for name, mut := range map[string]func(rp *Report){
		"guest with work":          func(rp *Report) { rp.Work = WorkUsual },
		"guest with queue":         func(rp *Report) { rp.Queue = 1 },
		"guest with d":             func(rp *Report) { rp.D = dA },
		"unknown state":            func(rp *Report) { rp.State = "paused" },
		"balance mixing units":     func(rp *Report) { rp.Balances[0].Unit, rp.Balances[0].Chain = types.UnitLightningMsat, "dogecoin" },
		"balance not adding up":    func(rp *Report) { rp.Balances[0].Unpaid = big.NewInt(-1) },
		"balance without an offer": func(rp *Report) { rp.Balances[0].Offer = "" },
		"balance offer twice":      func(rp *Report) { rp.Balances = append(rp.Balances, rp.Balances[0]) },
		"two balances of one tag":  func(rp *Report) { rp.Balances = append(rp.Balances, rp.Balances[0]) },
		"unknown flag":             func(rp *Report) { rp.Balances[0].Flags = []Flag{"frozen"} },
		"unknown block state":      func(rp *Report) { rp.Found = []FoundBlock{{Chain: types.Dogecoin, Hash: dA, State: "confirmed"}} },
		"a reason that is no code": func(rp *Report) {
			rp.Found = []FoundBlock{{Chain: types.Dogecoin, Hash: dA, State: BlockStale, Reason: "Not Sent"}}
		},
		"bad reject reason": func(rp *Report) {
			rp.Workers = []Worker{{Name: "x", Algorithm: "scrypt", Rate: big.NewInt(1), Rejects: []Reject{{"A B", 1}}}}
		},
		"two workers of one name":  func(rp *Report) { rp.Workers = append(rp.Workers, rp.Workers...) },
		"unknown scope":            func(rp *Report) { rp.Scope = 7 },
		"over 256 workers (guest)": func(rp *Report) { rp.Workers = make([]Worker, 0); rp.Count = 257 },
	} {
		rp := ok()
		if len(rp.Workers) == 0 && strings.Contains(name, "two workers") {
			rp.Workers = []Worker{{Name: "x", Algorithm: "scrypt", Rate: big.NewInt(1)}}
		}
		mut(&rp)
		if err := rp.Check(); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	rp := ok()
	if err := rp.Check(); err != nil {
		t.Fatal(err)
	}
	owner := sampleReport(rand.New(rand.NewPCG(1, 2)), ScopeOwner)
	owner.Balances = ok().Balances
	if err := owner.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("an owner's report with a balance")
	}
	owner.Balances, owner.Work, owner.D = nil, WorkUsual, dA
	if err := owner.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("d without a running ask")
	}
}

func TestReportSplitOneTooBig(t *testing.T) {
	rp := Report{Scope: ScopeOwner, E: eID, State: StateMining, Work: WorkUsual,
		Workers: []Worker{{Name: strings.Repeat("n", 300), Algorithm: "scrypt-aux", Rate: big.NewInt(1)}}}
	if _, err := rp.Rumors(alice, 1, 200); !errors.Is(err, ErrReportItemSize) {
		t.Fatal("a worker that fits nowhere", err)
	}
	// P3.7c-JS-1: the oversized item refused in every position — first, middle, last; a worker or a found block.
	small := func(i int) Worker {
		return Worker{Name: "w" + strconv.Itoa(i), Algorithm: "scrypt-aux", Rate: big.NewInt(1)}
	}
	big := Worker{Name: strings.Repeat("n", 900), Algorithm: "scrypt-aux", Rate: big.NewInt(1)}
	for pos := range 4 {
		rp := Report{Scope: ScopeOwner, E: eID, State: StateMining, Work: WorkUsual}
		for i := range 4 {
			if i == pos {
				rp.Workers = append(rp.Workers, big)
			} else {
				rp.Workers = append(rp.Workers, small(i))
			}
		}
		if _, err := rp.Rumors(alice, 1, 700); !errors.Is(err, ErrReportItemSize) {
			t.Errorf("oversized worker at %d: %v", pos, err)
		}
		rp.Workers[pos] = small(pos)
		if _, err := rp.Rumors(alice, 1, 700); err != nil {
			t.Errorf("without it, at %d: %v", pos, err)
		}
	}
}

// TestReportPartsNeverOverProperty: whatever the items and the limit, Rumors either refuses with ErrReportItemSize
// (and then some item alone does not fit) or returns parts each at most maxBytes, holding every worker once.
func TestReportPartsNeverOverProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 37))
	for i := range 400 {
		rp := Report{Scope: ScopeOwner, E: eID, State: StateMining, Work: WorkUsual}
		for k := range 1 + r.IntN(30) {
			rp.Workers = append(rp.Workers, Worker{Name: "w" + strconv.Itoa(k) + strings.Repeat("x", r.IntN(400)), Algorithm: "scrypt-aux",
				Rate: big.NewInt(r.Int64N(1 << 40)), LastShare: r.Int64N(1 << 31), Since: r.Int64N(9)})
		}
		for k := range r.IntN(4) {
			rp.Found = append(rp.Found, FoundBlock{Chain: types.Dogecoin, Hash: strings.Repeat(strconv.Itoa(k), 64), State: BlockPending})
		}
		limit := 300 + r.IntN(1500)
		parts, err := rp.Rumors(alice, 1, limit)
		if err != nil {
			if !errors.Is(err, ErrReportItemSize) {
				t.Fatalf("case %d: %v", i, err)
			}
			continue
		}
		n := 0
		for _, p := range parts {
			if evt.RumorSize(&p) > limit {
				t.Fatalf("case %d: a part of %d bytes over %d", i, evt.RumorSize(&p), limit)
			}
			back, err := ParseReport(&p, ScopeOwner)
			if err != nil {
				t.Fatal(err)
			}
			n += len(back.Workers)
		}
		if n != len(rp.Workers) {
			t.Fatalf("case %d: %d workers of %d", i, n, len(rp.Workers))
		}
	}
}

// offA is the event id of the SNP-04 offer the test balances name.
var offA = strings.Repeat("af", 32)

// P3R2-UX-02/03: period-open is a known flag; found carries the block's SNP-07 reason, written and read back; a
// non-code reason is dropped (the state stays), and an unknown code is kept.
func TestReportPeriodOpenAndFoundReason(t *testing.T) {
	rp, err := ParseReport(report(guestTags(
		[]string{"balance", strings.Repeat("bf", 32), "chain-sat", "dogecoin", "5", "0", "5", "period-open"},
		[]string{"found", "flokicoin", dA, "stale", "not-delivered"},
		[]string{"found", "flokicoin", strings.Repeat("c", 64), "stale", "No Code"},
		[]string{"found", "flokicoin", strings.Repeat("d", 64), "rejected", "future-code", "x"})), ScopeGuest)
	if err != nil {
		t.Fatal(err)
	}
	if b := rp.Balances[2]; !slices.Equal(b.Flags, []Flag{FlagPeriodOpen}) {
		t.Fatal(b)
	}
	if f := rp.Found; len(f) != 4 || f[1].Reason != ReasonNotDelivered || f[2].Reason != "" || f[2].State != BlockStale || f[3].Reason != "future-code" {
		t.Fatalf("%+v", f)
	}
	rp.Found = rp.Found[:2]
	parts, err := rp.Rumors(alice, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseReport(&parts[0], ScopeGuest)
	if err != nil || again.Found[1] != rp.Found[1] {
		t.Fatal(again.Found, err)
	}
	if !slices.Contains(FoundReasons, ReasonNotDelivered) || len(FoundReasons) != 6 {
		t.Fatal(FoundReasons)
	}
}
