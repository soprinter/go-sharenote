package snp08

import (
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/types"
)

var (
	carol   = "c" + strings.Repeat("0", 62) + "1" // a guest
	mallory = "d" + strings.Repeat("0", 62) + "2" // another guest
)

func guests(keys ...string) GuestFunc {
	return func(k string) bool {
		for _, g := range keys {
			if g == k {
				return true
			}
		}
		return false
	}
}

// TestAuthorize: owners ask and request; guests only request — their asks, statuses and reports are dropped; a key
// neither owner nor guest is dropped.
func TestAuthorize(t *testing.T) {
	c := cfg()
	g := guests(carol, alice)
	req := func(who string, tags ...[]string) *nip01.Event {
		return &nip01.Event{PubKey: who, Kind: KindReport, Tags: append([][]string{{"expiration", "100"}}, tags...)}
	}
	for _, x := range []struct {
		name  string
		ev    *nip01.Event
		scope Scope
		ok    bool
	}{
		{"owner ask", rumor(alice, 1, baseTags(dA, 100)...), ScopeOwner, true},
		{"guest ask: dropped", rumor(carol, 1, baseTags(dA, 100)...), 0, false},
		{"stranger ask", rumor(mallory, 1, baseTags(dA, 100)...), 0, false},
		{"owner request", req(bob), ScopeOwner, true},
		{"owner who is also a guest: owner", req(alice), ScopeOwner, true},
		{"guest request", req(carol), ScopeGuest, true},
		{"stranger request: dropped", req(mallory), 0, false},
		{"guest report (an e tag): dropped", req(carol, []string{"e", eID}), 0, false},
		{"guest status: dropped", &nip01.Event{PubKey: carol, Kind: KindStatus}, 0, false},
		{"owner status: dropped", &nip01.Event{PubKey: alice, Kind: KindStatus}, 0, false},
		{"guest found event: dropped", &nip01.Event{PubKey: carol, Kind: KindFound}, 0, false},
	} {
		s, ok := Authorize(&c, x.ev, g)
		if s != x.scope || ok != x.ok {
			t.Errorf("%s: %v %v", x.name, s, ok)
		}
	}
	if _, ok := Authorize(&c, req(carol), nil); ok {
		t.Fatal("no guest function: no guests")
	}
	// A guest's ask never reaches the queue: Apply drops it too.
	if d := Apply(&c, nil, rumor(carol, 1, baseTags(dA, 100)...), 0, 0); d.Effect != Silent {
		t.Fatal("a guest's ask was taken")
	}
}

func TestInterval(t *testing.T) {
	for _, c := range []struct {
		every int64
		scope Scope
		own   int64
		want  int64
	}{
		{60, ScopeOwner, 300, 60}, // an owner's interval is its own
		{60, ScopeGuest, 0, 60},
		{60, ScopeGuest, 120, 120},
		{60, ScopeGuest, 300, 300},
		{60, ScopeGuest, 301, 300}, // capped at 300
		{60, ScopeGuest, 1 << 40, 300},
		{600, ScopeGuest, 300, 600}, // never shortened
		{120, ScopeGuest, 90, 120},
	} {
		if got := Interval(c.every, c.scope, c.own); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestSubscriptions(t *testing.T) {
	s := Subscriptions{GuestEvery: 400}
	seen := map[string]int64{carol: 1000}
	last := func(k string) int64 {
		if v, ok := seen[k]; ok {
			return v
		}
		return -1
	}
	q := ReportRequest{From: carol, ID: strings.Repeat("1", 64), CreatedAt: 10, Expiration: 5000, Every: 60}
	if !s.Add(q, ScopeGuest, 1000) {
		t.Fatal("first request")
	}
	if h, _ := s.Held(carol); h.Interval != 300 || h.Next != 1300 {
		t.Fatalf("guest interval capped at 300: %+v", h)
	}
	// A replayed or older request from the same key is ignored.
	if s.Add(q, ScopeGuest, 1001) || s.Add(ReportRequest{From: carol, CreatedAt: 9, Expiration: 5000}, ScopeGuest, 1001) {
		t.Fatal("older request taken")
	}
	if d := s.Due(1299, last); len(d) != 0 {
		t.Fatal("due early")
	}
	seen[carol] = 1290
	if d := s.Due(1300, last); len(d) != 1 || d[0].Next != 1600 {
		t.Fatalf("due: %+v", d)
	}
	// Ten minutes without connection end a guest's request.
	if d := s.Due(1290+GuestIdle-1, last); len(d) != 1 {
		t.Fatal("ended early")
	}
	if d := s.Due(1290+GuestIdle, last); len(d) != 0 {
		t.Fatal("not ended after 10 minutes")
	}
	if _, ok := s.Held(carol); ok {
		t.Fatal("still held")
	}
	// An owner's request is not tied to a connection; it ends at its expiration.
	o := ReportRequest{From: alice, ID: strings.Repeat("2", 64), CreatedAt: 10, Expiration: 2000, Every: 60}
	s.Add(o, ScopeOwner, 1000)
	if d := s.Due(1060, last); len(d) != 1 || d[0].Interval != 60 {
		t.Fatalf("%+v", d)
	}
	if d := s.Due(1500, last); len(d) != 1 || d[0].Next != 1540 {
		t.Fatalf("missed answers are not replayed: %+v", d)
	}
	// A newer once request replaces the periodic one.
	if !s.Add(ReportRequest{From: alice, CreatedAt: 11, Expiration: 2000}, ScopeOwner, 1501) {
		t.Fatal("newer request")
	}
	if d := s.Due(1560, last); len(d) != 0 {
		t.Fatal("replaced request still answered")
	}
	if s.Add(o, ScopeOwner, 1600) {
		t.Fatal("replayed older periodic request after a newer once")
	}
	if s.Due(2000, last); len(s.held) != 0 {
		t.Fatal("expired requests kept")
	}
	// Never connected: a guest's request ends at once.
	s.Add(ReportRequest{From: mallory, CreatedAt: 1, Expiration: 9000, Every: 60}, ScopeGuest, 2000)
	if d := s.Due(2060, last); len(d) != 0 {
		t.Fatal("a guest with no connection answered")
	}
}

func TestSubscriptionsConcurrent(_ *testing.T) {
	var s Subscriptions
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k := strconv.Itoa(i % 4)
			s.Add(ReportRequest{From: k, CreatedAt: int64(i), Expiration: 1 << 30, Every: 60}, ScopeOwner, 0)
			s.Due(int64(i*60), func(string) int64 { return 0 })
			s.Held(k)
		}()
	}
	wg.Wait()
}

func view() *RigView {
	w := func(id, name string, rate int64) RigWorker {
		return RigWorker{Identity: id, Worker: Worker{Name: name, Algorithm: "scrypt-aux", Rate: big.NewInt(rate), LastShare: 1731000100}}
	}
	return &RigView{
		State: StateMining, Since: 1731000000, Work: WorkAsk, AskOwner: alice, AskD: dA, Queue: 2,
		Workers: []RigWorker{w(carol, "carol/asic1", 100), w(mallory, "mallory/asic1", 200), w(carol, "carol/asic2", 50), w("", "cpu", 7),
			{Identity: carol, Worker: Worker{Name: "carol/gpu", Algorithm: "sha256d-aux", Rate: big.NewInt(9)}}},
		Balances: map[string][]Balance{
			carol:   {{Offer: offA, Unit: types.UnitLightningMsat, Earned: big.NewInt(10), Paid: big.NewInt(4), Unpaid: big.NewInt(6), Flags: []Flag{FlagNoPayAddress}}},
			mallory: {{Unit: types.UnitChainSat, Chain: types.Dogecoin, Earned: big.NewInt(99), Paid: big.NewInt(0), Unpaid: big.NewInt(99)}},
		},
		Found: []RigFound{
			{FoundBlock{Chain: types.Dogecoin, Hash: strings.Repeat("1", 64), State: BlockPending}, []string{carol}},
			{FoundBlock{Chain: types.Flokicoin, Hash: strings.Repeat("2", 64), State: BlockAccepted}, []string{mallory}},
		},
	}
}

// TestRigViewScope: a guest sees only its own workers, balances and blocks — asking as itself never shows another
// guest's — and none of work, d or queue; an owner sees everything, and d only for its own running ask.
func TestRigViewScope(t *testing.T) {
	v := view()
	g, err := v.Report(eID, carol, ScopeGuest)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Workers) != 3 || g.Count != 3 || g.Work != "" || g.D != "" || g.Queue != 0 || len(g.Balances) != 1 || len(g.Found) != 1 ||
		g.Found[0].Chain != types.Dogecoin || len(g.Rates) != 2 || g.Rates[0].Algorithm != "scrypt-aux" || g.Rates[0].Rate.Int64() != 150 {
		t.Fatalf("%+v", g)
	}
	for _, w := range g.Workers {
		if !strings.HasPrefix(w.Name, "carol/") {
			t.Fatalf("another guest's worker %s", w.Name)
		}
	}
	rumors, _ := g.Rumors(bob, 1, 0)
	for _, tag := range rumors[0].Tags {
		if strings.Contains(strings.Join(tag, " "), "mallory") || tag[0] == "work" || tag[0] == "queue" || tag[0] == "d" {
			t.Fatalf("leaked %v", tag)
		}
	}
	if _, err := ParseReport(&rumors[0], ScopeGuest); err != nil {
		t.Fatal(err)
	}
	// A stranger's key (no workers) gets an empty report — nobody else's data.
	s, _ := v.Report(eID, strings.Repeat("9", 64), ScopeGuest)
	if len(s.Workers) != 0 || len(s.Balances) != 0 || len(s.Found) != 0 || len(s.Rates) != 0 {
		t.Fatalf("%+v", s)
	}
	o, _ := v.Report(eID, alice, ScopeOwner)
	if len(o.Workers) != 5 || o.D != dA || o.Work != WorkAsk || o.Queue != 2 || len(o.Balances) != 0 || len(o.Found) != 2 {
		t.Fatalf("%+v", o)
	}
	if o2, _ := v.Report(eID, bob, ScopeOwner); o2.D != "" {
		t.Fatal("an owner saw another owner's ask")
	}
	if _, err := v.Report(eID, alice, 0); err == nil {
		t.Fatal("unknown scope")
	}
}

func TestRigViewGuestBound(t *testing.T) {
	v := &RigView{State: StateMining, Work: WorkUsual}
	for i := range 300 {
		v.Workers = append(v.Workers, RigWorker{Identity: carol, Worker: Worker{Name: "w" + strconv.Itoa(i), Algorithm: "scrypt-aux", Rate: big.NewInt(1)}})
	}
	g, err := v.Report(eID, carol, ScopeGuest)
	if err != nil || len(g.Workers) != MaxGuestWorkers || g.Rates[0].Rate.Int64() != MaxGuestWorkers {
		t.Fatal(len(g.Workers), err)
	}
	if o, err := v.Report(eID, alice, ScopeOwner); err != nil || len(o.Workers) != 300 {
		t.Fatal(err)
	}
	// Duplicate worker names in the rig are refused, not silently merged.
	v.Workers = append(v.Workers, v.Workers[0])
	if _, err := v.Report(eID, alice, ScopeOwner); err == nil {
		t.Fatal("duplicate worker names")
	}
}
