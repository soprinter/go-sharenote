package snp07

import (
	"errors"
	"sync"
	"time"

	"github.com/ohstr/nmilat/nip98"
)

// Replay-memory bounds (SNP-07 §Auth): a key holds at most PerKeyIDs live auth ids, and once the memory is
// within PriorityReserve of its capacity only priority keys (those with a session, an entitlement or a block in
// flight) take a new one.
const (
	DefaultPerKeyIDs       = 64
	DefaultPriorityReserve = 1 << 16
)

// ErrKeyQuota is returned by ReplayGuard.Use for a key past its quota of live ids, or for a non-priority key when
// the memory is nearly full: that key alone is refused (rate-limited), every other key keeps authenticating.
var ErrKeyQuota = errors.New("snp07: the key holds its quota of live auth ids")

// ReplayGuard is the NSP's memory of accepted auth event ids: nmilat's nip98.SeenIDs, with a per-key quota in
// front of it, so no set of keys can fill it and lock every other client out (P3R1-ATT-07). Use is called only for
// an event whose every other check passed, so a forged event never takes a place. It is safe for concurrent use.
//
// A replay of an id a key holds is found in that key's own set first and never counts against its quota. Expired
// ids leave a key's set when the key is next seen; keys with no live id are dropped a few at a time on every Use,
// so no call sweeps the whole map.
type ReplayGuard struct {
	// Seen is the global cache; its capacity is Capacity (nip98.NewSeenIDs(Capacity)).
	Seen     *nip98.SeenIDs
	Capacity int
	// PerKey is the live ids a key may hold (0: DefaultPerKeyIDs); Reserve the room kept for priority keys (0:
	// DefaultPriorityReserve, at most half the capacity).
	PerKey  int
	Reserve int
	// Priority reports whether a key is one the NSP serves now; nil: none is.
	Priority func(pubkey string) bool

	mu   sync.Mutex
	keys map[string]map[string]time.Time // key → id → when it may be forgotten
}

// NewReplayGuard returns a guard of capacity live ids (0: nip98.DefaultSeenMax).
func NewReplayGuard(capacity int, priority func(string) bool) *ReplayGuard {
	if capacity <= 0 {
		capacity = nip98.DefaultSeenMax
	}
	return &ReplayGuard{Seen: nip98.NewSeenIDs(capacity), Capacity: capacity, Priority: priority}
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
	return min(res, r.Capacity/2)
}

// Use records id of key as spent until forgetAt: nip98.ErrReplayed for an id seen and not yet forgotten,
// ErrKeyQuota for a key past its quota (or a non-priority key in a nearly full memory), nip98.ErrReplayCacheFull
// when the global cache is full.
func (r *ReplayGuard) Use(key, id string, forgetAt, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.keys == nil {
		r.keys = map[string]map[string]time.Time{}
	}
	ids := r.keys[key]
	for i, until := range ids {
		if !now.Before(until) {
			delete(ids, i)
		}
	}
	if until, ok := ids[id]; ok && now.Before(until) {
		return nip98.ErrReplayed
	}
	if len(ids) >= r.perKey() {
		return ErrKeyQuota
	}
	if r.Seen.Len() >= r.Capacity-r.reserve() && (r.Priority == nil || !r.Priority(key)) {
		return ErrKeyQuota
	}
	if err := r.Seen.Use(id, forgetAt, now); err != nil {
		return err
	}
	if ids == nil {
		ids = map[string]time.Time{}
		r.keys[key] = ids
	}
	ids[id] = forgetAt
	r.prune(key, now)
	return nil
}

// prune drops up to two other keys whose ids have all expired (map order is random, so every key is reached).
func (r *ReplayGuard) prune(skip string, now time.Time) {
	n := 0
	for k, ids := range r.keys {
		if n == 2 {
			return
		}
		if k == skip {
			continue
		}
		n++
		live := false
		for _, until := range ids {
			if now.Before(until) {
				live = true
				break
			}
		}
		if !live {
			delete(r.keys, k)
		}
	}
}

// Keys is the number of keys with ids held (for metrics and tests).
func (r *ReplayGuard) Keys() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.keys)
}
