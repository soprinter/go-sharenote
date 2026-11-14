package snp08

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// MinEvery is the shortest report interval a request may ask for, in seconds.
const MinEvery = 60

// ReportRequest is an owner's kind:1730 request for a report: once, or every Every seconds until Expiration.
type ReportRequest struct {
	Owner      string
	ID         string
	CreatedAt  int64
	Expiration int64
	Every      int64 // 0: answer once
}

// Report request errors.
var (
	ErrReportRequest  = errors.New("snp08: malformed report request")
	ErrRequestExpired = errors.New("snp08: report request received expired: dropped without answer")
)

// ParseReportRequest reads a request: one expiration (a decimal), at most one every (a decimal of at least 60), and
// no e tag (that marks a report). A request received at or after its expiration is ErrRequestExpired.
func ParseReportRequest(r *nostr.Event, now int64) (ReportRequest, error) {
	if r.Kind != KindReport {
		return ReportRequest{}, ErrKind
	}
	q := ReportRequest{Owner: r.PubKey, ID: r.GetID(), CreatedAt: int64(r.CreatedAt)}
	bad := func(why string) (ReportRequest, error) { return q, fmt.Errorf("%w: %s", ErrReportRequest, why) }
	if evt.Count(r, "e") != 0 {
		return bad("an e tag marks a report, not a request")
	}
	exp, ok := evt.Value(r, "expiration")
	n, okd := evt.ParseDecimal(exp)
	if !ok || !okd || evt.Count(r, "expiration") != 1 || n > 1<<62 {
		return bad("expiration")
	}
	q.Expiration = int64(n)
	if c := evt.Count(r, "every"); c > 1 {
		return bad("every repeated")
	} else if c == 1 {
		v, _ := evt.Value(r, "every")
		e, ok := evt.ParseDecimal(v)
		if !ok || e < MinEvery || e > 1<<62 {
			return bad("every is not a decimal of at least 60")
		}
		q.Every = int64(e)
	}
	if q.Expiration <= now {
		return q, ErrRequestExpired
	}
	return q, nil
}

// Rumor returns the request's kind:1730 rumor.
func (q ReportRequest) Rumor() nostr.Event {
	r := nostr.Event{PubKey: q.Owner, CreatedAt: nostr.Timestamp(q.CreatedAt), Kind: KindReport, Content: "",
		Tags: nostr.Tags{{"expiration", strconv.FormatInt(q.Expiration, 10)}}}
	if q.Every > 0 {
		r.Tags = append(r.Tags, nostr.Tag{"every", strconv.FormatInt(q.Every, 10)})
	}
	r.ID = r.GetID()
	return r
}

// Replaces reports whether request q replaces the owner's earlier request p: a newer request from the same owner
// replaces the older one (created_at, ties to the larger id).
func (q ReportRequest) Replaces(p ReportRequest) bool {
	if q.Owner != p.Owner {
		return false
	}
	if q.CreatedAt != p.CreatedAt {
		return q.CreatedAt > p.CreatedAt
	}
	return q.ID > p.ID
}

// Mining is what the rig is mining.
type Mining string

// The mining modes.
const (
	MiningAsk     Mining = "ask"
	MiningUsual   Mining = "usual"
	MiningStandby Mining = "standby"
)

// AlgorithmRate is the rig's total rate in one algorithm, hashes per second.
type AlgorithmRate struct {
	Algorithm string
	Rate      *big.Int
}

// WorkerRate is one worker's own rate and last share time.
type WorkerRate struct {
	Name      string
	Algorithm string
	Rate      *big.Int
	LastShare int64
}

// Report is a rig's answer to a request (kind:1730 with e). D is set only when the running ask is the requester's
// own.
type Report struct {
	E       string
	Rates   []AlgorithmRate
	Workers []WorkerRate
	Mining  Mining
	D       string
	Queue   int
	// Part and Parts are set (1-based) on one of several reports split for size.
	Part, Parts int
}

func (rp Report) globalTags() nostr.Tags {
	tags := nostr.Tags{{"e", rp.E}}
	for _, r := range rp.Rates {
		tags = append(tags, nostr.Tag{"rate", r.Algorithm, r.Rate.String()})
	}
	tags = append(tags, nostr.Tag{"workers", strconv.Itoa(len(rp.Workers))}, nostr.Tag{"mining", string(rp.Mining)})
	if rp.D != "" {
		tags = append(tags, nostr.Tag{"d", rp.D})
	}
	return append(tags, nostr.Tag{"queue", strconv.Itoa(rp.Queue)})
}

func workerTag(w WorkerRate) nostr.Tag {
	return nostr.Tag{"worker", w.Name, w.Algorithm, w.Rate.String(), strconv.FormatInt(w.LastShare, 10)}
}

// Rumors returns the report as kind:1730 rumors from rig. When one rumor's JSON would exceed maxBytes (0: no limit),
// the workers are spread over several reports with the same e, each carrying ["part", i, n] and the global tags.
func (rp Report) Rumors(rig string, createdAt nostr.Timestamp, maxBytes int) ([]nostr.Event, error) {
	build := func(workers []WorkerRate, part, parts int) nostr.Event {
		r := nostr.Event{PubKey: rig, CreatedAt: createdAt, Kind: KindReport, Content: "", Tags: rp.globalTags()}
		for _, w := range workers {
			r.Tags = append(r.Tags, workerTag(w))
		}
		if parts > 1 {
			r.Tags = append(r.Tags, nostr.Tag{"part", strconv.Itoa(part), strconv.Itoa(parts)})
		}
		r.ID = r.GetID()
		return r
	}
	whole := build(rp.Workers, 1, 1)
	if maxBytes <= 0 || len(whole.String()) <= maxBytes {
		return []nostr.Event{whole}, nil
	}
	// Greedy packing; part numbers are written once the count is known.
	var groups [][]WorkerRate
	var cur []WorkerRate
	for _, w := range rp.Workers {
		next := append(append([]WorkerRate{}, cur...), w)
		if len(build(next, 99999, 99999).String()) > maxBytes {
			if len(cur) == 0 {
				return nil, fmt.Errorf("snp08: one worker does not fit in %d bytes", maxBytes)
			}
			groups = append(groups, cur)
			next = []WorkerRate{w}
		}
		cur = next
	}
	groups = append(groups, cur)
	out := make([]nostr.Event, len(groups))
	for i, g := range groups {
		out[i] = build(g, i+1, len(groups))
	}
	return out, nil
}

// ErrReport is wrapped by every ParseReport failure.
var ErrReport = errors.New("snp08: malformed report")

// ParseReport reads a report rumor: one e; rate tags (algorithm, decimal), one per algorithm; one workers count;
// worker tags (name, algorithm, decimal rate, decimal last share); one mining; at most one d; one queue; and an
// optional part i of n.
func ParseReport(r *nostr.Event) (Report, error) {
	var rp Report
	if r.Kind != KindReport {
		return rp, ErrKind
	}
	bad := func(why string) (Report, error) { return rp, fmt.Errorf("%w: %s", ErrReport, why) }
	one := func(name string) (string, bool) {
		if evt.Count(r, name) != 1 {
			return "", false
		}
		return evt.Value(r, name)
	}
	var ok bool
	if rp.E, ok = one("e"); !ok || !evt.IsHex64(rp.E) {
		return bad("e")
	}
	seen := map[string]bool{}
	for _, t := range evt.All(r, "rate") {
		if len(t) < 3 || !snp01.ValidAlgorithmID(t[1]) || t[1] == "" || !evt.IsDecimal(t[2]) || seen[t[1]] {
			return bad("rate")
		}
		seen[t[1]] = true
		v, _ := new(big.Int).SetString(t[2], 10)
		rp.Rates = append(rp.Rates, AlgorithmRate{t[1], v})
	}
	for _, t := range evt.All(r, "worker") {
		if len(t) < 5 || !snp01.ValidAlgorithmID(t[2]) || !evt.IsDecimal(t[3]) {
			return bad("worker")
		}
		last, ok := evt.ParseDecimal(t[4])
		if !ok || last > 1<<62 {
			return bad("worker last share")
		}
		v, _ := new(big.Int).SetString(t[3], 10)
		rp.Workers = append(rp.Workers, WorkerRate{t[1], t[2], v, int64(last)})
	}
	wc, ok := one("workers")
	n, okn := evt.ParseDecimal(wc)
	if !ok || !okn {
		return bad("workers")
	}
	m, ok := one("mining")
	if rp.Mining = Mining(m); !ok || rp.Mining != MiningAsk && rp.Mining != MiningUsual && rp.Mining != MiningStandby {
		return bad("mining")
	}
	if c := evt.Count(r, "d"); c > 1 {
		return bad("d repeated")
	} else if c == 1 {
		rp.D, _ = evt.Value(r, "d")
	}
	qv, ok := one("queue")
	q, okq := evt.ParseDecimal(qv)
	if !ok || !okq || q > 1<<31 {
		return bad("queue")
	}
	rp.Queue = int(q)
	if t, has := evt.First(r, "part"); has {
		i, ok1 := evt.ParseDecimal(t[min(1, len(t)-1)])
		k, ok2 := evt.ParseDecimal(t[min(2, len(t)-1)])
		if len(t) < 3 || !ok1 || !ok2 || i < 1 || i > k || k > 1<<20 || evt.Count(r, "part") != 1 {
			return bad("part")
		}
		rp.Part, rp.Parts = int(i), int(k)
	}
	if rp.Parts <= 1 && n != uint64(len(rp.Workers)) || rp.Parts > 1 && n < uint64(len(rp.Workers)) {
		return bad("workers count does not match the worker tags")
	}
	return rp, nil
}
