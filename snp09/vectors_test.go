package snp09

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

type vecFile struct {
	PriceHeader string `json:"price_header"`
	PriceEdges  []struct {
		Case   string
		Header string
		Valid  bool
	} `json:"price_edges"`
	ScheduleEdges []scheduleEdge `json:"schedule_edges"`
	Origin        string
	Binding       struct {
		Origin string
		Epoch  uint32
		Hex    string
	}
	Payments []struct {
		Case     string
		Check    *int
		Notes    []string
		Status   int
		Error    *string
		NowEpoch uint32 `json:"now_epoch"`
		Size     uint64
	}
	NoPrice   noPriceVec `json:"no_price"`
	MCPErrors []struct {
		Case        string
		JSON        string
		NoPrice     bool    `json:"no_price"`
		PriceHeader *string `json:"price_header"`
		Error       *string
	} `json:"mcp_errors"`
}

// noPriceVec is a service past its last epoch: its HTTP status and MCP error, and calls on one epoch state.
type noPriceVec struct {
	Status int
	MCP    json.RawMessage
	E0     int64
	Period int64
	Price  struct {
		G   string
		Z   string
		Max uint64
	}
	Calls []struct {
		Case        string
		Now         int64
		Notes       []string
		Status      int
		PriceHeader *string `json:"price_header"`
	}
}

// scheduleEdge is one epoch schedule at its edges: the until of Epoch, or what a fresh service advertises at Now
// (after Recover, when set); a nil result is none to advertise.
type scheduleEdge struct {
	Case       string
	E0         int64
	Period     int64
	Valid      bool
	Epoch      *uint32
	Until      *uint64
	Now        *int64
	Recover    *uint32
	Advertised *struct {
		Epoch     uint32
		Until     uint64
		Accepting bool
	}
}

// memSpent is the memory SpentSet the tests use.
type memSpent = MemorySpentSet

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.Load(t, "snp09.json", &v)
	return v
}

func TestVectorsPrice(t *testing.T) {
	v := load(t)
	o, err := ParsePrice(v.PriceHeader)
	if err != nil {
		t.Fatal(err)
	}
	if o.String() != v.PriceHeader || o.Epoch != 7 || o.Max != 16 || o.Size != 256 || len(o.Prices) != 1 {
		t.Fatalf("%+v → %s", o, o.String())
	}
	b := Binding(v.Binding.Origin, v.Binding.Epoch)
	if hex.EncodeToString(b[:]) != v.Binding.Hex {
		t.Fatalf("%x", b)
	}
	if got, err := Origin(v.Origin + "/v1/call?x=1"); err != nil || got != v.Origin {
		t.Fatal(got, err)
	}
}

// TestVectorsPriceEdges parses each price header at the edges of the number rules.
func TestVectorsPriceEdges(t *testing.T) {
	v := load(t)
	if len(v.PriceEdges) == 0 {
		t.Fatal("no price edges")
	}
	for _, c := range v.PriceEdges {
		if _, err := ParsePrice(c.Header); (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
	}
}

// TestVectorsPayments runs every payment case in order against one spent-set.
func TestVectorsPayments(t *testing.T) {
	v := load(t)
	base, _ := ParsePrice(v.PriceHeader)
	ver := &Verifier{Origin: v.Origin, Spent: &memSpent{}}
	for _, c := range v.Payments {
		o := base
		o.Size = c.Size
		o.Epoch = c.NowEpoch
		w := Window{Epoch: c.NowEpoch, Accepting: true}
		_, err := ver.Pay(context.Background(), &o, w, &Call{Notes: c.Notes}, time.Unix(1731000000, 0))
		if c.Status == 200 {
			if err != nil {
				t.Errorf("%s: %v", c.Case, err)
			}
			continue
		}
		var r *Refusal
		if !errors.As(err, &r) || r.Reason != *c.Error || c.Check == nil || r.Check != *c.Check {
			t.Errorf("%s: %v, want %s at check %v", c.Case, err, *c.Error, *c.Check)
		}
	}
}

func outcome(err error) (int, string, int) {
	var r *Refusal
	switch {
	case err == nil:
		return 200, "", 0
	case errors.As(err, &r):
		return 402, r.Reason, r.Check
	case errors.Is(err, ErrUnpaid):
		return 402, "", 0
	}
	return -1, err.Error(), 0
}

func strOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func intOf(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// TestVectorsKeyed runs the keyed calls in order on one keyed verifier: each caller proof checked (check 9).
func TestVectorsKeyed(t *testing.T) {
	var v struct {
		Origin string
		Keyed  struct {
			PriceHeader string `json:"price_header"`
			Calls       []struct {
				Case, Auth, Target, Method string
				Notes                      []string
				Body                       *string
				Now                        int64
				Status                     int
				Error                      *string
				Check                      *int
			}
		}
	}
	vectors.Load(t, "snp09.json", &v)
	o, err := ParsePrice(v.Keyed.PriceHeader)
	if err != nil || !o.Keyed || len(v.Keyed.Calls) == 0 {
		t.Fatal(err)
	}
	ver := &Verifier{Origin: v.Origin, Spent: &MemorySpentSet{}}
	for _, c := range v.Keyed.Calls {
		call := &Call{Notes: c.Notes, Auth: c.Auth, Target: c.Target, Method: c.Method}
		if c.Body != nil {
			call.Body, _ = hex.DecodeString(*c.Body)
		}
		_, err := ver.Pay(context.Background(), &o, Window{Epoch: o.Epoch, Accepting: true}, call, time.Unix(c.Now, 0))
		if st, e, ch := outcome(err); st != c.Status || e != strOf(c.Error) || ch != intOf(c.Check) {
			t.Errorf("%s: %d %q %d (%v)", c.Case, st, e, ch, err)
		}
	}
}

// TestVectorsSessions runs the calls of a service with sessions in order on one spent-set and one session store.
func TestVectorsSessions(t *testing.T) {
	var v struct {
		Origin   string
		Sessions struct {
			PriceHeader string `json:"price_header"`
			Calls       []struct {
				Case            string
				Now             int64
				Notes           []string
				Token           *string
				TokenFrom       *int `json:"token_from"`
				Status          int
				Error           *string
				Issued, Covered bool
			}
		}
	}
	vectors.Load(t, "snp09.json", &v)
	o, err := ParsePrice(v.Sessions.PriceHeader)
	if err != nil || o.Session != 600 || len(v.Sessions.Calls) == 0 {
		t.Fatal(err)
	}
	ver, store, issued := &Verifier{Origin: v.Origin, Spent: &MemorySpentSet{}}, &MemorySessions{}, map[int]string{}
	for i, c := range v.Sessions.Calls {
		token := strOf(c.Token)
		if c.TokenFrom != nil {
			token = issued[*c.TokenFrom]
		}
		ch, err := ver.Charge(context.Background(), &o, Window{Epoch: o.Epoch, Accepting: true}, &Call{Notes: c.Notes}, token, store, time.Unix(c.Now, 0))
		st, e, _ := outcome(err)
		got := [2]bool{ch != nil && ch.Session != "", ch != nil && ch.Covered}
		if st != c.Status || e != strOf(c.Error) || got != [2]bool{c.Issued, c.Covered} {
			t.Errorf("%s: %d %q %v (%v)", c.Case, st, e, got, err)
		}
		if got[0] {
			issued[i] = ch.Session
		}
	}
}

// Dropping an epoch forgets its spent notes only.
func TestMemorySpentSetDrop(t *testing.T) {
	s, ctx := &MemorySpentSet{}, context.Background()
	if ok, _ := s.AddAll(ctx, []SpentEntry{{Key: [32]byte{1}, Epoch: 6}, {Key: [32]byte{2}, Epoch: 7}}); !ok {
		t.Fatal("add")
	}
	if ok, _ := s.AddAll(ctx, []SpentEntry{{Key: [32]byte{3}, Epoch: 7}, {Key: [32]byte{3}, Epoch: 7}}); ok || s.Len() != 2 {
		t.Fatal("a key twice in one call adds nothing")
	}
	if err := s.Drop(ctx, 6); err != nil || s.Len() != 1 {
		t.Fatal(err, s.Len())
	}
	if spent, _ := s.ContainsAny(ctx, [][32]byte{{1}}); spent {
		t.Fatal("epoch 6 dropped")
	}
	if spent, _ := s.ContainsAny(ctx, [][32]byte{{2}}); !spent {
		t.Fatal("epoch 7 kept")
	}
}

// A payment records each note under the epoch its binding names.
func TestSpentEpochs(t *testing.T) {
	v := load(t)
	o, _ := ParsePrice(v.PriceHeader)
	spent := &MemorySpentSet{}
	ver := &Verifier{Origin: v.Origin, Spent: spent}
	for _, c := range v.Payments {
		if c.Status != 200 || c.NowEpoch != 8 {
			continue
		}
		oc := o
		oc.Epoch = 8
		if _, err := ver.Pay(context.Background(), &oc, Window{Epoch: 8, Accepting: true}, &Call{Notes: c.Notes}, time.Unix(1731000000, 0)); err != nil {
			t.Fatal(err)
		}
		if err := spent.Drop(context.Background(), 6); err != nil || spent.Len() != 1 {
			t.Fatal("a note bound to epoch 7 is kept through epoch 6", spent.Len())
		}
		if err := spent.Drop(context.Background(), 7); err != nil || spent.Len() != 0 {
			t.Fatal("and dropped with epoch 7")
		}
		return
	}
	t.Fatal("no payment in epoch 8")
}

// TestVectorsScheduleEdges holds Schedule.Validate, Schedule.End, Epochs.Recover and Epochs.Window to the vectors'
// verdicts at the edges of the schedule rule (SNP-09 §Epochs).
func TestVectorsScheduleEdges(t *testing.T) {
	v := load(t)
	if len(v.ScheduleEdges) == 0 {
		t.Fatal("no schedule edges")
	}
	for _, c := range v.ScheduleEdges {
		s := Schedule{E0: c.E0, Period: c.Period}
		if err := s.Validate(); (err == nil) != c.Valid {
			t.Errorf("%s: Validate %v, want valid %v", c.Case, err, c.Valid)
		}
		if c.Epoch != nil {
			u, err := s.End(*c.Epoch)
			if (err == nil) != (c.Until != nil) || (c.Until != nil && u != *c.Until) {
				t.Errorf("%s: End = %d, %v; want %v", c.Case, u, err, c.Until)
			}
			continue
		}
		e := &Epochs{Schedule: s}
		var err error
		if c.Recover != nil {
			err = e.Recover(*c.Recover)
		}
		var w Window
		if err == nil {
			w, err = e.Window(time.Unix(*c.Now, 0))
		}
		a := c.Advertised
		if (err == nil) != (a != nil) || (a != nil && (w.Epoch != a.Epoch || w.Until != a.Until || w.Accepting != a.Accepting)) {
			t.Errorf("%s: %+v, %v; want %+v", c.Case, w, err, a)
		}
	}
}

// TestVectorsNoPrice runs the calls of a service past its last epoch: Epochs.Window refusing gives a nil offer, so
// ErrNoPrice and StatusNoPrice; otherwise the window's offer through Pay.
func TestVectorsNoPrice(t *testing.T) {
	v := load(t)
	np := v.NoPrice
	if np.Status != StatusNoPrice || len(np.Calls) == 0 {
		t.Fatal(np.Status, len(np.Calls))
	}
	var want map[string]any
	b, _ := json.Marshal(NewMCPNoPrice())
	if err := json.Unmarshal(np.MCP, &want); err != nil || len(want) != 2 || want["code"] != float64(MCPNoPriceCode) || want["message"] != MCPNoPriceMessage {
		t.Fatalf("%s, want %s", b, np.MCP)
	}
	if _, _, err := ParseMCPError(np.MCP); !errors.Is(err, ErrNoPrice) {
		t.Fatal(err)
	}
	e := &Epochs{Schedule: Schedule{E0: np.E0, Period: np.Period}}
	ver := &Verifier{Origin: v.Origin, Spent: &memSpent{}}
	for _, c := range np.Calls {
		status, header := noPriceCall(t, e, ver, np, c.Now, c.Notes)
		if status != c.Status || (c.PriceHeader == nil) != (header == "") || (c.PriceHeader != nil && *c.PriceHeader != header) {
			t.Errorf("%s: %d %q, want %d %v", c.Case, status, header, c.Status, c.PriceHeader)
		}
	}
}

// noPriceCall answers one call at now: the status, and the price header of a 402.
func noPriceCall(t *testing.T, e *Epochs, ver *Verifier, np noPriceVec, now int64, notes []string) (int, string) {
	t.Helper()
	var o *Offer
	w, err := e.Window(time.Unix(now, 0))
	if err == nil {
		z, _ := snp01.ParseZBit(np.Price.Z)
		o = &Offer{Prices: []Price{{Algorithm: np.Price.G, ZBit: z}},
			Service: Service{Epoch: w.Epoch, Until: w.Until, Period: uint64(np.Period), Max: np.Price.Max, Size: DefaultSize}}
	} else if !errors.Is(err, ErrEpochRange) {
		t.Fatal(err)
	}
	_, err = ver.Pay(context.Background(), o, w, &Call{Notes: notes}, time.Unix(now, 0))
	var r *Refusal
	switch {
	case err == nil:
		return 200, ""
	case errors.Is(err, ErrNoPrice):
		return StatusNoPrice, ""
	case errors.Is(err, ErrUnpaid), errors.As(err, &r):
		return 402, o.String()
	}
	t.Fatal(err)
	return 0, ""
}

// TestVectorsMCPErrors reads each JSON-RPC error as sent: 402 and 503 only as written in digits, a 402's numbers
// through the header's number rule as written.
func TestVectorsMCPErrors(t *testing.T) {
	v := load(t)
	if len(v.MCPErrors) == 0 {
		t.Fatal("no mcp_errors")
	}
	for _, c := range v.MCPErrors {
		e, o, err := ParseMCPError([]byte(c.JSON))
		if errors.Is(err, ErrNoPrice) != c.NoPrice || (err == nil) != (c.PriceHeader != nil) {
			t.Errorf("%s: %v; want no_price %v, price %v", c.Case, err, c.NoPrice, c.PriceHeader)
			continue
		}
		if err != nil {
			continue
		}
		if o.String() != *c.PriceHeader || (c.Error == nil) != (e.Data.Error == "") || (c.Error != nil && *c.Error != e.Data.Error) {
			t.Errorf("%s: %s %q; want %s %v", c.Case, o.String(), e.Data.Error, *c.PriceHeader, c.Error)
		}
	}
}
