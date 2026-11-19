package snp08

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/types"
)

// Report timing and size bounds (SNP-08 §The report).
const (
	// MinEvery is the shortest report interval a request may ask for, in seconds.
	MinEvery = 60
	// MaxGuestEvery is the longest interval of its own a rig may answer a guest's live request at, in seconds.
	MaxGuestEvery = 300
	// GuestIdle is how long, in seconds, a guest may have no connection before the rig ends its live request.
	GuestIdle = 600
	// MaxGuestWorkers is the most workers a guest's report lists.
	MaxGuestWorkers = 256
)

// Scope is whom a report is for: an owner sees the whole rig, a guest only its own workers (SNP-08 §The report).
type Scope int

// The scopes.
const (
	ScopeOwner Scope = iota + 1
	ScopeGuest
)

func (s Scope) String() string {
	switch s {
	case ScopeOwner:
		return "owner"
	case ScopeGuest:
		return "guest"
	}
	return "scope(" + strconv.Itoa(int(s)) + ")"
}

// ReportRequest is an owner's or a guest's kind:1730 request for a report: once, or every Every seconds until
// Expiration.
type ReportRequest struct {
	From       string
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

// ParseReportRequest reads a request: one expiration (ParseExpiration), at most one every (a number of at least 60), and
// no e tag (that marks a report). A request received at or after its expiration is ErrRequestExpired. Who may send
// one is the rig's decision (Authorize).
func ParseReportRequest(r *nip01.Event, now int64) (ReportRequest, error) {
	if r.Kind != KindReport {
		return ReportRequest{}, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return ReportRequest{}, ErrCreatedAt
	}
	q := ReportRequest{From: r.PubKey, ID: evt.ID(r), CreatedAt: int64(r.CreatedAt)}
	bad := func(why string) (ReportRequest, error) { return q, fmt.Errorf("%w: %s", ErrReportRequest, why) }
	if evt.Count(r, "e") != 0 {
		return bad("an e tag marks a report, not a request")
	}
	exp, ok := evt.Value(r, "expiration")
	n, valid := ParseExpiration(exp)
	if !ok || !valid || evt.Count(r, "expiration") != 1 {
		return bad("expiration")
	}
	q.Expiration = n
	if c := evt.Count(r, "every"); c > 1 {
		return bad("every repeated")
	} else if c == 1 {
		v, _ := evt.Value(r, "every")
		e, ok := evt.ParseNumber(v)
		if !ok || e < MinEvery {
			return bad("every is not a number of at least 60")
		}
		q.Every = int64(e)
	}
	if q.Expiration <= now {
		return q, ErrRequestExpired
	}
	return q, nil
}

// Rumor returns the request's kind:1730 rumor.
func (q ReportRequest) Rumor() nip01.Event {
	r := nip01.Event{PubKey: q.From, CreatedAt: uint64(q.CreatedAt), Kind: KindReport, Content: "",
		Tags: [][]string{{"expiration", strconv.FormatInt(q.Expiration, 10)}}}
	if q.Every > 0 {
		r.Tags = append(r.Tags, []string{"every", strconv.FormatInt(q.Every, 10)})
	}
	r.ID = evt.ID(&r)
	return r
}

// Replaces reports whether request q replaces the same key's earlier request p: a newer request from the same key
// replaces the older one (created_at, ties to the larger id).
func (q ReportRequest) Replaces(p ReportRequest) bool {
	if q.From != p.From {
		return false
	}
	if q.CreatedAt != p.CreatedAt {
		return q.CreatedAt > p.CreatedAt
	}
	return q.ID > p.ID
}

// RigState is a report's state tag: whether the rig's work has a parent chain.
type RigState string

// The rig states.
const (
	StateMining  RigState = "mining"
	StateStandby RigState = "standby"
)

// Work is a report's work tag: what the rig mines (owners only).
type Work string

// The work values.
const (
	WorkAsk   Work = "ask"
	WorkUsual Work = "usual"
)

// Flag says why some of a balance is not paid yet.
type Flag string

// The balance flags (SNP-08 §Amounts).
const (
	// FlagNoPayAddress: every payout SNP-05 §Zaps, Paying holds at the guest's destination (P3F13-2): no lightning
	// Pay announcement that is valid, or its first lightning destination fails a check of Paying — the server (or one
	// taking no zap of a period: the held list of snp05.PlanSettles / PlanLnPeriods, N2SF-4, N2SF-21), the callback
	// or the invoice it answers (amount, range, description hash, network, a
	// payment hash answered again). Its pay waits until its destination answers a usable invoice — its announcement,
	// its address or its server fixed: an action of the guest's, unlike an SNP-07 held payment. Only a request the
	// payer itself refuses — not valid by SNP-05 §Zaps, or payout-unreadable — carries no flag (P3R14-COR-03).
	FlagNoPayAddress Flag = "no-pay-address"
	// FlagCapReached: the current period's cap is spent; notes until its end are not paid (SNP-04 §Per note).
	FlagCapReached Flag = "cap-reached"
	// FlagBelowMin: some unpaid amount is in periods each owing less than the guest's server's minSendable that no zap
	// carries now (SNP-05 §Settling, N2SF-10, N2SF-21: the carried list of snp05.PlanSettles / PlanLnPeriods); it waits
	// for a later zap of at least minSendable. It is not a failed payment. A lower minSendable on the guest's Lightning
	// server pays it sooner, and a server whose maxSendable is below twice its minSendable may never take one (N2SF-26).
	FlagBelowMin Flag = "below-min"
	// FlagPeriodOpen: some unpaid amount is from a period not yet ended, or whose final part is not yet published:
	// it is paid after that part (SNP-05 §Settling) — routine settlement lag, never money owed late (P3R2-UX-02).
	FlagPeriodOpen Flag = "period-open"
)

func knownFlag(f Flag) bool {
	return f == FlagNoPayAddress || f == FlagCapReached || f == FlagBelowMin || f == FlagPeriodOpen
}

// BlockState is a found block's state.
type BlockState string

// The block states.
const (
	BlockPending  BlockState = "pending"
	BlockAccepted BlockState = "accepted"
	BlockStale    BlockState = "stale"
	BlockRejected BlockState = "rejected"
	BlockMatured  BlockState = "matured"
	BlockOrphaned BlockState = "orphaned"
)

func knownBlockState(s string) bool {
	switch BlockState(s) {
	case BlockPending, BlockAccepted, BlockStale, BlockRejected, BlockMatured, BlockOrphaned:
		return true
	}
	return false
}

// UnitName is the balance tag's spelling of a sharenote.types.v1 Amount unit: lightning-msat, chain-sat, chain-msat;
// "" for a unit SNP-08 does not name.
func UnitName(u types.Unit) string {
	switch u {
	case types.UnitLightningMsat:
		return "lightning-msat"
	case types.UnitChainSat:
		return "chain-sat"
	case types.UnitChainMsat:
		return "chain-msat"
	}
	return ""
}

// ParseUnitName is UnitName's inverse; false for a name SNP-08 does not define.
func ParseUnitName(s string) (types.Unit, bool) {
	switch s {
	case "lightning-msat":
		return types.UnitLightningMsat, true
	case "chain-sat":
		return types.UnitChainSat, true
	case "chain-msat":
		return types.UnitChainMsat, true
	}
	return 0, false
}

// AlgorithmRate is the total rate in one algorithm of the workers a report covers, hashes per second.
type AlgorithmRate struct {
	Algorithm string
	Rate      *big.Int
}

// Shares counts a worker's shares since it connected.
type Shares struct{ Accepted, Rejected, Stale uint64 }

// Reject counts a worker's shares or connections the rig refused for Reason since it connected.
type Reject struct {
	Reason string
	Count  uint64
}

// Worker is one miner of a report: its own rate and last share, and the optional per-worker tags.
type Worker struct {
	Name      string
	Algorithm string
	Rate      *big.Int
	LastShare int64
	Since     int64 // when it connected; 0: not stated
	Shares    *Shares
	Rejects   []Reject
	Diff      *snp01.ZBit // its current share target
}

// Balance is a guest's pay under one offer in one (unit, chain): earned, paid and unpaid over every period of that
// offer since the guest's identity first worked under it at any rig of the offer — issuer-wide, as the offer's
// SNP-05 receipts and payouts know no rig (SNP-08 §Amounts, P3R2-UX-01) —, and why some is not paid yet. Amounts of different (unit, chain) are never added (Amounts gives them as sharenote.types.v1 Amounts, which
// refuse to).
type Balance struct {
	Offer                string // the SNP-04 offer's event id, 64 lowercase hex
	Unit                 types.Unit
	Chain                types.ChainID // "" for lightning-msat
	Earned, Paid, Unpaid *big.Int
	Flags                []Flag
}

// Tag returns the balance's (unit, chain).
func (b Balance) Tag() types.Tag { return types.Tag{Unit: b.Unit, Chain: b.Chain} }

// balanceKey is what a report holds one balance for: (offer, unit, chain).
type balanceKey struct {
	offer string
	tag   types.Tag
}

func (b Balance) key() balanceKey { return balanceKey{b.Offer, b.Tag()} }

// Amounts returns earned, paid and unpaid as Amounts of the balance's (unit, chain). A parsed balance's amounts are
// at most the 40 digits an Amount holds (SNP-01 §Decimals), so only a hand-built Balance errs.
func (b Balance) Amounts() (earned, paid, unpaid types.Amount, err error) {
	if earned, err = types.NewAmount(b.Unit, b.Chain, b.Earned); err != nil {
		return
	}
	if paid, err = types.NewAmount(b.Unit, b.Chain, b.Paid); err != nil {
		return
	}
	unpaid, err = types.NewAmount(b.Unit, b.Chain, b.Unpaid)
	return
}

// FoundBlock is a report's found tag: a block found by the workers the report covers.
type FoundBlock struct {
	Chain types.ChainID
	Hash  string // 64 lowercase hex, the chain's display order
	State BlockState
	// Reason is the block's SNP-07 BlockState.reason the rig copied (SNP-08 §Found reasons, P3R2-UX-03): "" none, else
	// a code of a-z 0-9 - (one this reader may not know: shown as an unknown reason). ReasonNotDelivered with
	// BlockStale is shown as "not sent by the NSP", never as a lost race.
	Reason string
}

// ReasonNotDelivered is SNP-07's reason for a block the NSP never sent: with BlockStale, "not sent by the NSP".
const ReasonNotDelivered = "not-delivered"

// FoundReasons is SNP-07's reason list, as a found tag carries it (closed and append-only there).
var FoundReasons = []string{"aux-root-mismatch", "not-delivered", "untracked", "node-rejected", "block-malformed", "coinbase-mismatch"}

// Report is a rig's answer to a request (kind:1730 with e). An owner's report (Scope ScopeOwner) carries Work, Queue
// and, when the running ask is the requester's own, D; a guest's carries none of them, may carry Balances, and lists
// at most MaxGuestWorkers workers. State and Work are "" when their value is one this reader does not know (the tag is
// then in Skipped).
type Report struct {
	Scope    Scope
	E        string
	State    RigState
	Since    int64 // when the rig entered State
	Work     Work
	D        string
	Queue    int
	Rates    []AlgorithmRate
	Count    int // the workers tag: across all parts
	Workers  []Worker
	Balances []Balance
	Found    []FoundBlock
	// Skipped are the tags this reader does not know, or whose defined element holds a value it does not know
	// (SNP-08 §Extension), for display as unknown. Rumors never writes them.
	Skipped [][]string
	// Part and Parts are set (1-based) on one of several reports split for size.
	Part, Parts int
}

func (rp *Report) globalTags() [][]string {
	tags := [][]string{{"e", rp.E}, {"state", string(rp.State), strconv.FormatInt(rp.Since, 10)}}
	if rp.Scope == ScopeOwner {
		tags = append(tags, []string{"work", string(rp.Work)})
		if rp.D != "" {
			tags = append(tags, []string{"d", rp.D})
		}
		tags = append(tags, []string{"queue", strconv.Itoa(rp.Queue)})
	}
	for _, r := range rp.Rates {
		tags = append(tags, []string{"rate", r.Algorithm, r.Rate.String()})
	}
	tags = append(tags, []string{"workers", strconv.Itoa(rp.Count)})
	if rp.Scope == ScopeGuest {
		for _, b := range rp.Balances {
			t := []string{"balance", b.Offer, UnitName(b.Unit), string(b.Chain), b.Earned.String(), b.Paid.String(), b.Unpaid.String()}
			for _, f := range b.Flags {
				t = append(t, string(f))
			}
			tags = append(tags, t)
		}
	}
	return tags
}

func workerTags(w *Worker) [][]string {
	tags := [][]string{{"worker", w.Name, w.Algorithm, w.Rate.String(), strconv.FormatInt(w.LastShare, 10)}}
	if w.Since > 0 {
		tags = append(tags, []string{"since", w.Name, strconv.FormatInt(w.Since, 10)})
	}
	if s := w.Shares; s != nil {
		tags = append(tags, []string{"shares", w.Name, u64(s.Accepted), u64(s.Rejected), u64(s.Stale)})
	}
	for _, r := range w.Rejects {
		tags = append(tags, []string{"reject", w.Name, r.Reason, u64(r.Count)})
	}
	if w.Diff != nil {
		tags = append(tags, []string{"diff", w.Name, w.Diff.String()})
	}
	return tags
}

func foundTag(f FoundBlock) []string {
	t := []string{"found", string(f.Chain), f.Hash, string(f.State)}
	if f.Reason != "" {
		t = append(t, f.Reason)
	}
	return t
}

func u64(v uint64) string { return strconv.FormatUint(v, 10) }

// Rumors returns the report as kind:1730 rumors from rig, in the tag order e, state, work, d, queue, rate…, workers,
// balance…, then each worker's tags (worker, since, shares, reject…, diff), then found…. Count is set to the number of
// workers. When one rumor's JSON would exceed maxBytes (0: no limit), the workers and found blocks are spread over
// several reports with the same e, each carrying ["part", i, n] and the other tags repeated, every tag of a worker in
// the part of its worker tag; one that fits in no part alone is ErrReportItemSize, and no part exceeds maxBytes. The
// report is checked first (Check's pre-checks), and every rumor written reads back by ParseReport (P3R13-UX-L03): a
// report that fits is built and read back once (P3R14-LAT-02); a split one is read back whole, then each part. Packing is linear (P3R14-LAT-01): a rumor's JSON size is the size
// of its envelope plus each tag's JSON and its comma, so each item is sized once and parts are filled by a running
// sum, never by trial builds.
func (rp Report) Rumors(rig string, createdAt uint64, maxBytes int) ([]nip01.Event, error) {
	rp.Count = len(rp.Workers)
	if err := rp.precheck(); err != nil {
		return nil, err
	}
	type item [][]string
	items := make([]item, 0, len(rp.Workers)+len(rp.Found))
	for i := range rp.Workers {
		items = append(items, workerTags(&rp.Workers[i]))
	}
	for _, f := range rp.Found {
		items = append(items, item{foundTag(f)})
	}
	global := rp.globalTags()
	build := func(group []item, part, parts int) nip01.Event {
		n := len(global) + 1
		for _, it := range group {
			n += len(it)
		}
		r := nip01.Event{PubKey: rig, CreatedAt: createdAt, Kind: KindReport, Content: "", Tags: append(make([][]string, 0, n), global...)}
		for _, it := range group {
			r.Tags = append(r.Tags, it...)
		}
		if parts > 1 {
			r.Tags = append(r.Tags, []string{"part", strconv.Itoa(part), strconv.Itoa(parts)})
		}
		r.ID = evt.ID(&r)
		return r
	}
	readBack := func(rs []nip01.Event) ([]nip01.Event, error) {
		for i := range rs {
			if err := readsBack(&rs[i], rp.Scope); err != nil { // each rumor as a reader reads it, created_at included
				return nil, err
			}
		}
		return rs, nil
	}
	whole := build(items, 1, 1)
	if maxBytes <= 0 || evt.RumorSize(&whole) <= maxBytes {
		return readBack([]nip01.Event{whole})
	}
	// Split: the whole report reads back first, so a value no reader reads is ErrReport before any size question,
	// wherever it stands (one more parse, linear; the unsplit path above builds and parses once).
	if err := readsBack(&whole, rp.Scope); err != nil {
		return nil, err
	}
	// The envelope: the global tags and the widest part tag (part numbers are written once the count is known, and
	// the 99999 sized here is never shorter); every item adds its tags' JSON and one comma each.
	base := build(nil, 99999, 99999)
	baseSize := evt.RumorSize(&base)
	tooBig := fmt.Errorf("%w: one worker or block does not fit in %d bytes", ErrReportItemSize, maxBytes)
	var groups [][]item
	start, sum := 0, baseSize
	for i, it := range items {
		size := 0
		for _, t := range it {
			size += evt.TagSize(t) + 1
		}
		if baseSize+size > maxBytes { // it fits in no part, wherever it stands
			return nil, tooBig
		}
		if sum+size > maxBytes {
			groups = append(groups, items[start:i])
			start, sum = i, baseSize
		}
		sum += size
	}
	groups = append(groups, items[start:])
	out := make([]nip01.Event, len(groups))
	for i, g := range groups {
		out[i] = build(g, i+1, len(groups))
		if evt.RumorSize(&out[i]) > maxBytes {
			return nil, tooBig
		}
	}
	return readBack(out)
}

// ErrReportItemSize ("report-item-size") is returned by Rumors when one worker (with its tags) or one found block does
// not fit in a part of maxBytes on its own, wherever it stands: no part is ever sent above the limit.
var ErrReportItemSize = errors.New("snp08: report-item-size")

// Check reports whether rp can be written as SNP-08 defines it for its Scope (P3R13-UX-L03, COR-02: one list of
// bounds, the reader's): its pre-checks (precheck), then the whole report, written as one rumor, must read back by
// ParseReport for its Scope with nothing skipped (every value one a reader knows: a builder writes only what every
// reader reads, so no report a rig writes is one a reader refuses or drops a tag of).
func (rp *Report) Check() error {
	if err := rp.precheck(); err != nil {
		return err
	}
	tags := rp.globalTags()
	for i := range rp.Workers {
		tags = append(tags, workerTags(&rp.Workers[i])...)
	}
	for _, f := range rp.Found {
		tags = append(tags, foundTag(f))
	}
	whole := nip01.Event{Kind: KindReport, Tags: tags}
	return readsBack(&whole, rp.Scope)
}

// precheck is what a written rumor cannot show, and what no single part of a split report shows (P3R14-LAT-02: so
// Rumors reads back only the rumors it writes): a workers count below the workers listed; for a guest no work, d or
// queue; for an owner no balance; no negative worker since; no found reason that is not a code; no worker name and
// no found block (chain, hash) twice across the whole report.
func (rp *Report) precheck() error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", ErrReport, why) }
	switch {
	case rp.Count < len(rp.Workers):
		return bad("workers count")
	case rp.Scope == ScopeGuest && (rp.Work != "" || rp.D != "" || rp.Queue != 0):
		return bad("a guest's report: no work, d or queue")
	case rp.Scope == ScopeOwner && len(rp.Balances) > 0:
		return bad("an owner's report: no balance")
	}
	names := make(map[string]bool, len(rp.Workers))
	for i := range rp.Workers {
		w := &rp.Workers[i]
		if w.Since < 0 {
			return bad("worker " + strconv.Quote(w.Name) + ": since")
		}
		if names[w.Name] {
			return bad("two workers of one name")
		}
		names[w.Name] = true
	}
	blocks := make(map[[2]string]bool, len(rp.Found))
	for _, f := range rp.Found {
		if f.Reason != "" && !isReason(f.Reason) { // a reader drops it silently, keeping the state alone
			return bad("found: reason")
		}
		k := [2]string{string(f.Chain), f.Hash}
		if blocks[k] {
			return bad("a block found twice")
		}
		blocks[k] = true
	}
	return nil
}

// readsBack is nil when r reads by ParseReport for scope with no tag skipped, else an ErrReport.
func readsBack(r *nip01.Event, scope Scope) error {
	got, err := ParseReport(r, scope)
	switch {
	case errors.Is(err, ErrReport):
		return err
	case err != nil:
		return fmt.Errorf("%w: %w", ErrReport, err)
	case len(got.Skipped) > 0:
		return fmt.Errorf("%w: a value no reader knows: %v", ErrReport, got.Skipped[0])
	}
	return nil
}

// checkBalance is the reader's rule on a balance whose amounts it parsed (at most 40 digits each, not negative).
func checkBalance(b Balance) error {
	bad := func(why string) error { return fmt.Errorf("%w: balance: %s", ErrReport, why) }
	if !evt.IsHex64(b.Offer) {
		return bad("the offer is an event id, 64 lowercase hex")
	}
	switch b.Unit {
	case types.UnitLightningMsat:
		if b.Chain != "" {
			return bad("lightning-msat names no chain")
		}
	case types.UnitChainSat, types.UnitChainMsat:
		if !b.Chain.Valid() {
			return bad("a chain unit names a ChainId")
		}
	default:
		return bad("unit")
	}
	if new(big.Int).Add(b.Paid, b.Unpaid).Cmp(b.Earned) != 0 {
		return bad("unpaid is earned less paid")
	}
	seen := map[Flag]bool{}
	for _, f := range b.Flags {
		if !knownFlag(f) || seen[f] {
			return bad("flag")
		}
		seen[f] = true
	}
	return nil
}

// isReason reports a refusal code of the rig: lowercase a-z0-9-, not empty.
func isReason(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ErrReport is wrapped by every ParseReport failure.
var ErrReport = errors.New("snp08: malformed report")

// ParseReport reads a report rumor as a reader of scope reads it (an owner of the rig, or a guest on its stratum):
// one e; one state (mining or standby, and a number since); for an owner one work, one queue and at most one d (64
// lowercase hex, only with work ask), and no balance; for a guest no work, d or queue and at most 256 workers; rate
// tags (algorithm, decimal), one per algorithm; one workers count; worker tags (a name unique in the report,
// algorithm, decimal rate, number last share); per-worker since, shares, reject and diff tags, each naming a worker of
// this report (part), one each per worker — reject one per worker and reason; balance tags (a known unit, a ChainId
// for a chain unit and none for lightning-msat, unpaid = earned − paid, distinct known flags), one per unit and
// chain; found tags (a ChainId, 64 lowercase hex, distinct); and an optional part i of n.
//
// SNP-08 §Extension: an unknown tag is skipped; so is a tag whose state, work, unit, flag, block state or reason is a
// value this reader does not know (a reason outside a-z0-9-), keeping the rest — both land in Skipped. A tag whose
// numbers, hashes or chain ids are malformed makes the report not valid.
func ParseReport(r *nip01.Event, scope Scope) (Report, error) {
	rp := Report{Scope: scope}
	if r.Kind != KindReport {
		return rp, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return rp, ErrCreatedAt
	}
	bad := func(why string) (Report, error) { return rp, fmt.Errorf("%w: %s", ErrReport, why) }
	if scope != ScopeOwner && scope != ScopeGuest {
		return bad("scope")
	}
	skip := func(t []string) { rp.Skipped = append(rp.Skipped, append([]string(nil), t...)) }
	count := map[string]int{}
	algs := map[string]bool{}
	workerAt := map[string]int{}
	var perWorker [][]string
	balanceTags := map[balanceKey]bool{}
	blocks := map[[2]string]bool{}
	for _, t := range r.Tags {
		if len(t) == 0 {
			continue
		}
		count[t[0]]++
		switch t[0] {
		case "e":
			if len(t) < 2 || !evt.IsHex64(t[1]) {
				return bad("e")
			}
			rp.E = t[1]
		case "state":
			if len(t) < 2 {
				return bad("state")
			}
			switch s := RigState(t[1]); s {
			case StateMining, StateStandby:
				if len(t) < 3 {
					return bad("state since")
				}
				since, ok := evt.ParseNumber(t[2])
				if !ok {
					return bad("state since")
				}
				rp.State, rp.Since = s, int64(since)
			default:
				skip(t)
			}
		case "work":
			if len(t) < 2 {
				return bad("work")
			}
			if w := Work(t[1]); w == WorkAsk || w == WorkUsual {
				rp.Work = w
			} else {
				skip(t)
			}
		case "d":
			if len(t) < 2 || !evt.IsHex64(t[1]) {
				return bad("d")
			}
			rp.D = t[1]
		case "queue":
			q, ok := evt.ParseNumber(at(t, 1))
			if !ok {
				return bad("queue")
			}
			rp.Queue = int(q)
		case "rate":
			if len(t) < 3 || t[1] == "" || !snp01.ValidAlgorithmID(t[1]) || !evt.IsDecimal(t[2]) || algs[t[1]] {
				return bad("rate")
			}
			algs[t[1]] = true
			v, _ := evt.ParseBig(t[2], evt.MaxDigits) // IsDecimal above: at most 20 digits
			rp.Rates = append(rp.Rates, AlgorithmRate{t[1], v})
		case "workers":
			n, ok := evt.ParseNumber(at(t, 1))
			if !ok {
				return bad("workers")
			}
			rp.Count = int(n)
		case "worker":
			if len(t) < 5 || t[1] == "" || !snp01.ValidAlgorithmID(t[2]) || !evt.IsDecimal(t[3]) {
				return bad("worker")
			}
			if _, dup := workerAt[t[1]]; dup {
				return bad("two workers of one name")
			}
			last, ok := evt.ParseNumber(t[4])
			if !ok {
				return bad("worker last share")
			}
			v, _ := evt.ParseBig(t[3], evt.MaxDigits) // IsDecimal above: at most 20 digits
			workerAt[t[1]] = len(rp.Workers)
			rp.Workers = append(rp.Workers, Worker{Name: t[1], Algorithm: t[2], Rate: v, LastShare: int64(last)})
		case "since", "shares", "reject", "diff":
			perWorker = append(perWorker, t)
		case "balance":
			b, known, err := parseBalance(t)
			if err != nil {
				return rp, err
			}
			if !known {
				skip(t)
				continue
			}
			if balanceTags[b.key()] {
				return bad("two balances of one offer, unit and chain")
			}
			balanceTags[b.key()] = true
			rp.Balances = append(rp.Balances, b)
		case "found":
			if len(t) < 4 || !types.ChainID(t[1]).Valid() || !evt.IsHex64(t[2]) {
				return bad("found")
			}
			k := [2]string{t[1], t[2]}
			if blocks[k] {
				return bad("a block found twice")
			}
			blocks[k] = true
			if !knownBlockState(t[3]) {
				skip(t)
				continue
			}
			fb := FoundBlock{Chain: types.ChainID(t[1]), Hash: t[2], State: BlockState(t[3])}
			if len(t) > 4 && isReason(t[4]) { // any other value is not a reason: the state alone is shown
				fb.Reason = t[4]
			}
			rp.Found = append(rp.Found, fb)
		case "part":
			i, ok1 := evt.ParseNumber(at(t, 1))
			k, ok2 := evt.ParseNumber(at(t, 2))
			if !ok1 || !ok2 || i < 1 || i > k {
				return bad("part")
			}
			rp.Part, rp.Parts = int(i), int(k)
		default:
			skip(t)
		}
	}
	for _, name := range []string{"e", "state", "workers"} {
		if count[name] != 1 {
			return bad("exactly one " + name)
		}
	}
	if count["part"] > 1 {
		return bad("part repeated")
	}
	switch scope {
	case ScopeOwner:
		if count["work"] != 1 || count["queue"] != 1 || count["d"] > 1 || count["balance"] > 0 {
			return bad("an owner's report: one work, one queue, at most one d, no balance")
		}
		if rp.D != "" && rp.Work == WorkUsual {
			return bad("d with no ask running")
		}
	case ScopeGuest:
		if count["work"]+count["d"]+count["queue"] > 0 {
			return bad("a guest's report has no work, d or queue")
		}
		if rp.Count > MaxGuestWorkers {
			return bad("a guest's report lists at most 256 workers")
		}
	}
	type key struct{ name, tag string }
	once := map[key]bool{}
	reasons := map[[2]string]bool{}
	for _, t := range perWorker {
		i, ok := workerAt[at(t, 1)]
		if !ok {
			return bad(t[0] + " names no worker of this report")
		}
		w := &rp.Workers[i]
		if t[0] != "reject" {
			if once[key{w.Name, t[0]}] {
				return bad(t[0] + " repeated for a worker")
			}
			once[key{w.Name, t[0]}] = true
		}
		switch t[0] {
		case "since":
			v, ok := evt.ParseNumber(at(t, 2))
			if !ok {
				return bad("since")
			}
			w.Since = int64(v)
		case "shares":
			a, ok1 := evt.ParseNumber(at(t, 2))
			r, ok2 := evt.ParseNumber(at(t, 3))
			s, ok3 := evt.ParseNumber(at(t, 4))
			if !ok1 || !ok2 || !ok3 {
				return bad("shares")
			}
			w.Shares = &Shares{a, r, s}
		case "reject":
			n, ok := evt.ParseNumber(at(t, 3))
			if len(t) < 4 || !ok {
				return bad("reject")
			}
			if !isReason(t[2]) {
				skip(t)
				continue
			}
			if reasons[[2]string{w.Name, t[2]}] {
				return bad("reject repeated for a worker and reason")
			}
			reasons[[2]string{w.Name, t[2]}] = true
			w.Rejects = append(w.Rejects, Reject{t[2], n})
		case "diff":
			z, err := snp01.ParseZBit(at(t, 2))
			if err != nil {
				return bad("diff")
			}
			w.Diff = &z
		}
	}
	if rp.Parts <= 1 && rp.Count != len(rp.Workers) || rp.Parts > 1 && rp.Count < len(rp.Workers) {
		return bad("workers count does not match the worker tags")
	}
	return rp, nil
}

// at returns t[i], or "" past its end.
func at(t []string, i int) string {
	if i < len(t) {
		return t[i]
	}
	return ""
}

// parseBalance reads ["balance", offer, unit, chain, earned, paid, unpaid, flag...]. known is false for a unit or
// flag this reader does not know (the tag is skipped); err is set for a malformed tag of a known unit, or a
// malformed offer id whatever the unit.
func parseBalance(t []string) (b Balance, known bool, err error) {
	bad := func(why string) (Balance, bool, error) {
		return b, false, fmt.Errorf("%w: balance: %s", ErrReport, why)
	}
	if len(t) < 7 {
		return bad("offer, unit, chain, earned, paid, unpaid")
	}
	if !evt.IsHex64(t[1]) {
		return bad("the offer is an event id, 64 lowercase hex")
	}
	unit, ok := ParseUnitName(t[2])
	if !ok {
		return b, false, nil
	}
	b = Balance{Offer: t[1], Unit: unit, Chain: types.ChainID(t[3])}
	for _, f := range t[7:] {
		if !knownFlag(Flag(f)) {
			return b, false, nil
		}
		b.Flags = append(b.Flags, Flag(f))
	}
	for i, p := range []**big.Int{&b.Earned, &b.Paid, &b.Unpaid} {
		// SNP-08: an amount is at most the 40 digits of a sharenote.types.v1 Amount (SNP-01 §Decimals, P3F11-1).
		v, ok := evt.ParseBig(t[4+i], types.MaxAmountDigits)
		if !ok {
			return bad("amounts are numbers of at most 40 digits")
		}
		*p = v
	}
	if err := checkBalance(b); err != nil {
		return b, false, err
	}
	return b, true, nil
}
