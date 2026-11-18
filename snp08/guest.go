package snp08

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"sync"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// GuestFunc reports whether key is a guest of the rig: it has a live connection on a stratum listed under the rig's
// key in an SNP-04 offer's stratum tag, under the identity its username names (SNP-04 §Username).
type GuestFunc func(key string) bool

// Authorize decides whether the rig takes a received rumor, and in which scope (SNP-08 §Transport): an ask (kind
// 1728) only from an owner; a report request (kind 1730 without e) from an owner, else from a guest. Every other
// message — an ask from a guest, a report request from neither, a status, a report — is dropped without answer
// (ok false). A key that is both an owner and a guest is an owner.
func Authorize(cfg *Config, rumor *nip01.Event, guest GuestFunc) (scope Scope, ok bool) {
	_, owner := cfg.Owners[rumor.PubKey]
	switch {
	case rumor.Kind == KindAsk && owner:
		return ScopeOwner, true
	case rumor.Kind != KindReport || evt.Count(rumor, "e") != 0:
		return 0, false
	case owner:
		return ScopeOwner, true
	case guest != nil && guest(rumor.PubKey):
		return ScopeGuest, true
	}
	return 0, false
}

// Interval is how often the rig answers a live request asking every seconds: every, or for a guest the rig's own
// longer interval own, at most MaxGuestEvery (SNP-08 §The report). It never shortens every.
func Interval(every int64, scope Scope, own int64) int64 {
	if scope == ScopeGuest && own > every {
		return max(every, min(own, MaxGuestEvery))
	}
	return every
}

// Subscription is a held report request: answered at Next, then every Interval seconds until the request expires.
type Subscription struct {
	Request  ReportRequest
	Scope    Scope
	Interval int64 // 0: answered once
	Next     int64
}

// Subscriptions holds the latest report request of each key (SNP-08 §The report): a newer request from a key replaces
// its older one, an older one is ignored, a live request is answered at its interval until it expires, and a guest's
// ends once the guest has had no connection for GuestIdle seconds. It is safe for concurrent use.
type Subscriptions struct {
	// GuestEvery is the rig's own interval for guests' live requests (0: none); Interval caps it at MaxGuestEvery.
	GuestEvery int64

	mu   sync.Mutex
	held map[string]*Subscription
}

// Add holds a request the rig took (Authorize, then ParseReportRequest at now) and reports whether it is answered now:
// false for a request the key's held one replaces (an older version, or a replayed one).
func (s *Subscriptions) Add(q ReportRequest, scope Scope, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held == nil {
		s.held = map[string]*Subscription{}
	}
	if h, ok := s.held[q.From]; ok && !q.Replaces(h.Request) {
		return false
	}
	sub := &Subscription{Request: q, Scope: scope}
	if q.Every > 0 {
		sub.Interval = Interval(q.Every, scope, s.GuestEvery)
		sub.Next = now + sub.Interval
	}
	// A once request is held too, until it expires, so a replay of an older one stays ignored.
	s.held[q.From] = sub
	return true
}

// Due ends the requests that expired at or before now and the guests' requests whose guest's last live connection
// (lastSeen, now while connected, below 0 when never) is GuestIdle seconds or more before now; it returns the live
// requests due at now, by key, each moved to its next answer.
func (s *Subscriptions) Due(now int64, lastSeen func(key string) int64) []Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Subscription
	keys := make([]string, 0, len(s.held))
	for k := range s.held {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub := s.held[k]
		if sub.Request.Expiration <= now {
			delete(s.held, k)
			continue
		}
		if sub.Scope == ScopeGuest {
			if seen := lastSeen(k); seen < 0 || now-seen >= GuestIdle {
				delete(s.held, k)
				continue
			}
		}
		if sub.Interval == 0 || sub.Next > now {
			continue
		}
		for sub.Next <= now {
			sub.Next += sub.Interval
		}
		out = append(out, *sub)
	}
	return out
}

// Held returns the key's held request, if any.
func (s *Subscriptions) Held(key string) (Subscription, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.held[key]
	if !ok {
		return Subscription{}, false
	}
	return *h, true
}

// RigWorker is one worker as the rig knows it: the identity its username credits (SNP-04 §Username; the rig's own
// key, or "", for a built-in miner or a worker of the operator's own rigs) and what a report states of it. Names are
// unique in the rig.
type RigWorker struct {
	Identity string
	Worker
}

// RigFound is a block the rig found, with the identities of the workers that found it.
type RigFound struct {
	FoundBlock
	Identities []string
}

// RigView is what a rig knows when it answers a report request: its state, its work, the running ask, the queue, its
// workers, each guest's balances (by identity) and its found blocks.
type RigView struct {
	State    RigState
	Since    int64
	Work     Work
	AskOwner string // the running ask's owner, when Work is WorkAsk
	AskD     string
	Queue    int
	Workers  []RigWorker
	Balances map[string][]Balance
	Found    []RigFound
}

// ErrScope is returned by RigView.Report for a scope it does not know.
var ErrScope = errors.New("snp08: unknown report scope")

// Report builds the answer to request e from requester in scope (SNP-08 §The report): an owner sees every worker, the
// work, the queue, and d only when the running ask is its own; a guest sees only its own workers — those whose
// Identity is its key, the first MaxGuestWorkers of them in the rig's order — its own balances and the blocks its
// workers found, and none of work, d or queue. Rates are the covered workers' totals per algorithm, sorted by
// algorithm id.
func (v *RigView) Report(e, requester string, scope Scope) (Report, error) {
	rp := Report{Scope: scope, E: e, State: v.State, Since: v.Since}
	mine := func(ids []string) bool { return slices.Contains(ids, requester) }
	switch scope {
	case ScopeOwner:
		rp.Work, rp.Queue = v.Work, v.Queue
		if v.Work == WorkAsk && v.AskOwner == requester {
			rp.D = v.AskD
		}
		mine = func([]string) bool { return true }
	case ScopeGuest:
		rp.Balances = append(rp.Balances, v.Balances[requester]...)
	default:
		return Report{}, ErrScope
	}
	totals := map[string]*big.Int{}
	for _, w := range v.Workers {
		if !mine([]string{w.Identity}) {
			continue
		}
		if scope == ScopeGuest && len(rp.Workers) == MaxGuestWorkers {
			break
		}
		rp.Workers = append(rp.Workers, w.Worker)
		if totals[w.Algorithm] == nil {
			totals[w.Algorithm] = new(big.Int)
		}
		if w.Rate != nil {
			totals[w.Algorithm].Add(totals[w.Algorithm], w.Rate)
		}
	}
	algs := make([]string, 0, len(totals))
	for a := range totals {
		algs = append(algs, a)
	}
	sort.Strings(algs)
	for _, a := range algs {
		rp.Rates = append(rp.Rates, AlgorithmRate{a, totals[a]})
	}
	for _, f := range v.Found {
		if mine(f.Identities) {
			rp.Found = append(rp.Found, f.FoundBlock)
		}
	}
	rp.Count = len(rp.Workers)
	if err := rp.Check(); err != nil {
		return Report{}, fmt.Errorf("snp08: rig view: %w", err)
	}
	return rp, nil
}
