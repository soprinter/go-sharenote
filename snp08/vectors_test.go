package snp08

import (
	"errors"
	"math/big"
	"reflect"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

type askFile struct {
	Rig struct {
		Owners     map[string]int
		Algorithms []string
		DefaultZ   string `json:"default_z"`
		MaxQueue   int    `json:"max_queue"`
		MaxAhead   int64  `json:"max_ahead"`
	}
	Steps []struct {
		Case  string
		Input struct {
			Kind   string
			Now    int64
			Rumor  *nip01.Event
			Weight string
			Owner  string
			D      string
		}
		Expect []map[string]any
	}
	AskEdges []struct {
		Case  string
		Rumor nip01.Event
		Valid bool
	} `json:"ask_edges"`
	ReportRequests []struct {
		Case   string
		Rumor  nip01.Event
		Now    int64
		Expect string
	} `json:"report_requests"`
	Reports []struct {
		Case  string
		Rumor nip01.Event
		Valid bool
	}
	QueueBounds []struct {
		Case string
		askFile
	} `json:"queue_bounds"`
	AheadBounds []struct {
		Case string
		askFile
	} `json:"ahead_bounds"`
}

func (s Status) asMap() map[string]any {
	m := map[string]any{"d": s.D, "e": s.E, "state": string(s.State)}
	if s.G != "" {
		m["g"] = s.G
	}
	if s.Z != "" {
		m["z"] = s.Z
	}
	if s.Queue > 0 {
		m["queue"] = float64(s.Queue)
	}
	if s.Progress != nil {
		if z, ok := s.Progress.ZBit(); ok {
			m["progress"] = []any{float64(s.Progress.Notes), z.String()}
		}
	}
	if s.Reason != "" {
		m["reason"] = string(s.Reason)
	}
	return m
}

// ok8 drops a rig method's error (the memory store never fails), panicking on one.
func ok8(out []Status, err error) []Status {
	if err != nil {
		panic(err)
	}
	return out
}

func noErr(err error) {
	if err != nil {
		panic(err)
	}
}

func vectorConfig(v askFile, store RigStore) Config {
	return Config{Owners: v.Rig.Owners, Algorithms: v.Rig.Algorithms, DefaultZ: snp01.MustParseZBit(v.Rig.DefaultZ), MaxQueue: v.Rig.MaxQueue, MaxAhead: v.Rig.MaxAhead, Store: store}
}

func vectorRig(t *testing.T) (*Rig, askFile) {
	var v askFile
	vectors.Load(t, "snp08.json", &v)
	rig, err := NewRig(vectorConfig(v, nil))
	if err != nil {
		t.Fatal(err)
	}
	return rig, v
}

// TestVectorsRig replays the scripted sequence and requires exactly the statuses of each step.
func TestVectorsRig(t *testing.T) {
	rig, v := vectorRig(t)
	testRigScript(t, v, func() *Rig { return rig })
}

// TestVectorsRigRestarts replays the script with a new rig over the same store before every step: the same statuses.
func TestVectorsRigRestarts(t *testing.T) {
	_, v := vectorRig(t)
	store := &MemoryRigStore{}
	testRigScript(t, v, func() *Rig {
		rig, err := NewRig(vectorConfig(v, store))
		if err != nil {
			t.Fatal(err)
		}
		return rig
	})
}

func testRigScript(t *testing.T, v askFile, next func() *Rig) {
	if len(v.Steps) == 0 {
		t.Fatal("no steps")
	}
	var rig *Rig
	for _, s := range v.Steps {
		rig = next()
		var got []Status
		switch in := s.Input; in.Kind {
		case "ask":
			got = ok8(rig.Ask(in.Rumor, in.Now))
		case "tick":
			got = ok8(rig.Tick(in.Now))
		case "mined":
			w, _ := new(big.Int).SetString(in.Weight, 10)
			got = ok8(rig.Mined(w, in.Now))
		case "stop":
			got = ok8(rig.Stop(in.Owner, in.D, in.Now))
		case "forget":
			noErr(rig.Prune(in.Now))
		default:
			t.Fatalf("%s: input kind %q", s.Case, in.Kind)
		}
		gm := make([]map[string]any, len(got))
		for i, st := range got {
			gm[i] = st.asMap()
		}
		if len(gm) == 0 && len(s.Expect) == 0 {
			continue
		}
		if !reflect.DeepEqual(gm, s.Expect) {
			t.Fatalf("%s:\n got  %v\n want %v", s.Case, gm, s.Expect)
		}
		// Every status is a well-formed kind:1729 rumor.
		for _, st := range got {
			r := st.Rumor("00000000000000000000000000000000000000000000000000000000000000aa", 1)
			if _, err := ParseStatus(&r); err != nil {
				t.Fatalf("%s: status %v does not parse: %v", s.Case, st, err)
			}
		}
	}
	// After the script: the queue is empty and the rig is back on its usual work.
	if rig.Head() != nil || len(rig.Queue()) != 0 {
		t.Fatal("queue not empty")
	}
}

// Asks at the edges of the number rule (priority) and of b; report requests and reports, valid or not.
func TestVectorsNumbers(t *testing.T) {
	_, v := vectorRig(t)
	if len(v.AskEdges) == 0 || len(v.ReportRequests) == 0 || len(v.Reports) == 0 {
		t.Fatal("no edges")
	}
	for _, c := range v.AskEdges {
		if _, err := ParseAsk(&c.Rumor); (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
	}
	for _, c := range v.ReportRequests {
		_, err := ParseReportRequest(&c.Rumor, c.Now)
		got := "valid"
		switch {
		case errors.Is(err, ErrRequestExpired):
			got = "expired"
		case err != nil:
			got = "invalid"
		}
		if got != c.Expect {
			t.Errorf("%s: %s (%v), want %s", c.Case, got, err, c.Expect)
		}
	}
	for _, c := range v.Reports {
		if _, err := ParseReport(&c.Rumor); (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
	}
}

// TestR3A15QueueBounds: a rig with no bound set (MaxQueue 0, the vectors' null) takes every ask; one with a bound
// refuses the ask past it with queue-full (SNP-08 §Queue), as in the vectors.
func TestR3A15QueueBounds(t *testing.T) {
	_, v := vectorRig(t)
	if len(v.QueueBounds) != 2 || v.QueueBounds[0].Rig.MaxQueue != 0 {
		t.Fatal("want an unbounded and a bounded rig")
	}
	for _, c := range v.QueueBounds {
		rig, err := NewRig(vectorConfig(c.askFile, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range c.Steps {
			got := ok8(rig.Ask(s.Input.Rumor, s.Input.Now))
			gm := make([]map[string]any, len(got))
			for i, st := range got {
				gm[i] = st.asMap()
			}
			if !reflect.DeepEqual(gm, s.Expect) {
				t.Fatalf("%s, %s:\n got  %v\n want %v", c.Case, s.Case, gm, s.Expect)
			}
		}
	}
	// 0 and less are no bound
	for _, mq := range []int{0, -1} {
		var u askFile
		u.Rig = v.QueueBounds[0].Rig
		u.Rig.MaxQueue = mq
		rig, err := NewRig(vectorConfig(u, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range v.QueueBounds[0].Steps {
			for _, st := range ok8(rig.Ask(s.Input.Rumor, s.Input.Now)) {
				if st.State == Refused {
					t.Fatalf("MaxQueue %d: %s refused %s", mq, s.Case, st.Reason)
				}
			}
		}
	}
}

// TestR4A07AheadBounds: a rig with no expiration bound set, or a bound of 0 (the vectors' null and 0), accepts any
// expiration; one with a bound refuses an expiration past it with over-limit (SNP-08 §Expiration), as in the vectors.
func TestR4A07AheadBounds(t *testing.T) {
	_, v := vectorRig(t)
	if len(v.AheadBounds) != 3 || v.AheadBounds[1].Rig.MaxAhead != 0 || v.AheadBounds[2].Rig.MaxAhead != 600 {
		t.Fatal("want rigs with no bound, a bound of 0 and one of 600 s")
	}
	run := func(name string, c askFile) {
		rig, err := NewRig(vectorConfig(c, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range c.Steps {
			got := ok8(rig.Ask(s.Input.Rumor, s.Input.Now))
			gm := make([]map[string]any, len(got))
			for i, st := range got {
				gm[i] = st.asMap()
			}
			if !reflect.DeepEqual(gm, s.Expect) {
				t.Fatalf("%s, %s:\n got  %v\n want %v", name, s.Case, gm, s.Expect)
			}
		}
	}
	for _, c := range v.AheadBounds {
		run(c.Case, c.askFile)
	}
	// less than 0 is no bound, as 0
	u := v.AheadBounds[1].askFile
	u.Rig.MaxAhead = -1
	run("MaxAhead -1", u)
}
