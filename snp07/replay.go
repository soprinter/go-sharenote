package snp07

import (
	"container/heap"
	"errors"
	"sync"
	"time"

	"github.com/ohstr/nmilat/nip98"
)

// Replay-memory bounds (SNP-07 §Auth): a key holds at most PerKeyIDs live auth ids, and once the live ids are
// within PriorityReserve of the capacity only priority keys (those with a session, an entitlement or a block in
// flight) take a new one.
const (
	DefaultPerKeyIDs       = 64
	DefaultPriorityReserve = 1 << 16
	DefaultReplayCapacity  = 1 << 20
)

// sweepBatch bounds how many expired ids one Use deletes from the maps: the live count is exact at every call
// (whole seconds expire at once), the memory itself is freed a batch at a time, so no call stalls on a mass expiry.
const sweepBatch = 256

// Replay-guard refusals: both are rate-limited for that key alone, every other key keeps authenticating.
var (
	// ErrKeyQuota: the key holds its quota of live ids.
	ErrKeyQuota = errors.New("snp07: the key holds its quota of live auth ids")
	// ErrMemoryNearlyFull: the live ids are within the priority reserve of the capacity and the key is not one the
	// NSP serves; a new key gets in once ids expire (P3R2-ATT-09).
	ErrMemoryNearlyFull = errors.New("snp07: the auth replay memory is nearly full; only keys the NSP serves take a new id")
)

// ReplayGuard is the NSP's memory of accepted auth event ids (SNP-07 §Auth): a set per key — an event id commits to
// its pubkey, so a replay is always found in its own key's set — with a per-key quota, a reserve kept for priority
// keys and a global capacity, all measured on **live** ids (P3R2-ATT-09). Ids expire by whole seconds from a
// time-bucketed queue: a call costs O(1) amortised, never a scan of the memory, and holds no lock across a sweep of
// it (P3R2-LAT-03). Use is called only for an event whose every other check passed, so a forged event never takes a
// place. It is safe for concurrent use.
type ReplayGuard struct {
	// Capacity is the most live ids held (0: DefaultReplayCapacity); past it every call is refused
	// nip98.ErrReplayCacheFull.
	Capacity int
	// PerKey is the live ids a key may hold (0: DefaultPerKeyIDs); Reserve the room kept for priority keys (0:
	// DefaultPriorityReserve, at most half the capacity).
	PerKey  int
	Reserve int
	// Priority reports whether a key is one the NSP serves now; nil: none is.
	Priority func(pubkey string) bool

	mu      sync.Mutex
	keys    map[string]map[string]int64 // key → id → the unix second from which it is forgotten
	buckets map[int64][]replayEntry     // forget second → the ids recorded to be forgotten then
	order   secHeap                     // the buckets' seconds
	sweep   [][]replayEntry             // expired buckets whose ids are still in keys, deleted sweepBatch per call
	live    int
}

type replayEntry struct {
	key, id string
	sec     int64
}

type secHeap []int64

func (h secHeap) Len() int           { return len(h) }
func (h secHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h secHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *secHeap) Push(x any)        { *h = append(*h, x.(int64)) }
func (h *secHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// NewReplayGuard returns a guard of capacity live ids (0: DefaultReplayCapacity).
func NewReplayGuard(capacity int, priority func(string) bool) *ReplayGuard {
	if capacity <= 0 {
		capacity = DefaultReplayCapacity
	}
	return &ReplayGuard{Capacity: capacity, Priority: priority}
}

func (r *ReplayGuard) capacity() int {
	if r.Capacity > 0 {
		return r.Capacity
	}
	return DefaultReplayCapacity
}

func (r *ReplayGuard) perKey() int {
	if r.PerKey > 0 {
		return r.PerKey
	}
	return DefaultPerKeyIDs
}

func (r *ReplayGuard) reserve() int {
	res := r.Reserve
	if res <= 0 {
		res = DefaultPriorityReserve
	}
	return min(res, r.capacity()/2)
}

// forgetSecond rounds a forget time up to a whole second, so an id is never forgotten early.
func forgetSecond(t time.Time) int64 {
	s := t.Unix()
	if t.After(time.Unix(s, 0)) {
		s++
	}
	return s
}

// Use records id of key as spent until forgetAt: nip98.ErrReplayed for an id seen and not yet forgotten,
// ErrKeyQuota for a key past its quota, ErrMemoryNearlyFull for a non-priority key once the live ids reach the
// capacity less the reserve, nip98.ErrReplayCacheFull at the capacity.
func (r *ReplayGuard) Use(key, id string, forgetAt, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.keys == nil {
		r.keys, r.buckets = map[string]map[string]int64{}, map[int64][]replayEntry{}
	}
	nowSec := now.Unix()
	r.expire(nowSec)
	ids := r.keys[key]
	n := 0
	for i, sec := range ids {
		if sec <= nowSec {
			delete(ids, i) // expired: already off the live count
			continue
		}
		n++
	}
	if sec, ok := ids[id]; ok && sec > nowSec {
		return nip98.ErrReplayed
	}
	switch {
	case n >= r.perKey():
		return ErrKeyQuota
	case r.live >= r.capacity():
		return nip98.ErrReplayCacheFull
	case r.live >= r.capacity()-r.reserve() && (r.Priority == nil || !r.Priority(key)):
		return ErrMemoryNearlyFull
	}
	if ids == nil {
		ids = map[string]int64{}
		r.keys[key] = ids
	}
	sec := max(forgetSecond(forgetAt), nowSec+1)
	ids[id] = sec
	if _, ok := r.buckets[sec]; !ok {
		heap.Push(&r.order, sec)
	}
	r.buckets[sec] = append(r.buckets[sec], replayEntry{key, id, sec})
	r.live++
	return nil
}

// expire takes every bucket whose second has come off the live count, and deletes up to sweepBatch expired ids from
// the maps.
func (r *ReplayGuard) expire(nowSec int64) {
	for r.order.Len() > 0 && r.order[0] <= nowSec {
		sec := heap.Pop(&r.order).(int64)
		b := r.buckets[sec]
		delete(r.buckets, sec)
		r.live -= len(b)
		r.sweep = append(r.sweep, b) // the bucket itself: O(1) however many ids expire at once
	}
	for n := 0; n < sweepBatch && len(r.sweep) > 0; {
		b := r.sweep[0]
		k := min(len(b), sweepBatch-n)
		for _, e := range b[:k] {
			if ids := r.keys[e.key]; ids != nil {
				if ids[e.id] == e.sec {
					delete(ids, e.id)
				}
				if len(ids) == 0 {
					delete(r.keys, e.key)
				}
			}
		}
		n += k
		if k == len(b) {
			r.sweep[0] = nil
			r.sweep = r.sweep[1:]
		} else {
			clear(b[:k])
			r.sweep[0] = b[k:]
		}
	}
	if len(r.sweep) == 0 {
		r.sweep = nil
	}
}

// Keys is the number of keys with ids held (for metrics and tests).
func (r *ReplayGuard) Keys() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.keys)
}

// Live is the number of live ids as of the last call (for metrics and tests).
func (r *ReplayGuard) Live() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.live
}
