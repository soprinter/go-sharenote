package snp07test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// genH5S5 generates the cases of a block's signed states (H5-EV-1): the move table, Proven and VerifyBlockRow.
func genH5S5(b *builder) {
	genCanMove(b)
	genProven(b)
	genBlockRows(b)
	genJCS(b)
}

// JCSInput is a "jcs" input: a JSON text and the domain tag a signature over it opens with.
type JCSInput struct {
	JSON string `json:"json"`
	Tag  string `json:"tag"`
}

func evalJCS(raw json.RawMessage) (any, error) {
	in, err := decode[JCSInput](raw)
	if err != nil {
		return nil, err
	}
	c, err := snp07.JCS([]byte(in.JSON))
	if err != nil {
		code := ErrName(err)
		if code == "other" {
			code = "jcs-json"
		}
		return obj{"canonical": nil, "digest": nil, "error": code}, nil
	}
	d := sha256.Sum256(append([]byte(in.Tag), c...))
	return obj{"canonical": string(c), "digest": hx(d[:]), "error": nil}, nil
}

// genJCS: RFC 8785 on the shapes a signed export holds (H5S5-14, H5S5R1-ATT-08: hashub's evidence bundle hub_sig is
// SHA-256("hashub-bundle-v2" ‖ JCS of the bundle with hub_sig ""), so a js/py verifier has the same bytes to match).
func genJCS(b *builder) {
	const tag = "hashub-bundle-v2"
	add := func(name, in, canonical string) {
		w := map[string]any{"canonical": canonical, "error": nil}
		b.add("jcs", name, JCSInput{JSON: in, Tag: tag}, w)
	}
	bad := func(name, in, code string) {
		b.add("jcs", name, JCSInput{JSON: in, Tag: tag}, map[string]any{"canonical": nil, "error": code})
	}
	add("members sorted, whitespace dropped", ` { "b" : 1 , "a" : [ true , null , "x" ] } `, `{"a":[true,null,"x"],"b":1}`)
	add("names sorted by UTF-16 code units: U+E000 after U+1F600's surrogates", `{"\ue000":1,"\ud83d\ude00":2,"z":3}`, "{\"z\":3,\"😀\":2,\"\ue000\":1}")
	add("strings: only quote, backslash and controls escaped (controls as b f n r t or u00xx lowercase), the rest literal",
		`"<&>\u2028\"\\\n\u0001\u001F\u00e9\/"`, "\"<&>\u2028\\\"\\\\\\n\\u0001\\u001f\u00e9/\"")
	add("integers as written, at ±2^53", `{"n":-9007199254740992,"p":9007199254740992,"z":0}`, `{"n":-9007199254740992,"p":9007199254740992,"z":0}`)
	add("nested objects sorted at every depth", `{"rows":[{"z":"1","a":{"y":2,"x":1}}],"format":"hashub.export.v2"}`,
		`{"format":"hashub.export.v2","rows":[{"a":{"x":1,"y":2},"z":"1"}]}`)
	add("empty containers", `{"a":[],"b":{}}`, `{"a":[],"b":{}}`)
	bad("a fraction: refused, never rounded", `{"x":1.5}`, "jcs-number")
	bad("an exponent: refused", `{"x":1e3}`, "jcs-number")
	bad("an integer past 2^53: refused", `{"x":9007199254740993}`, "jcs-number")
	bad("not JSON", `{"x":`, "jcs-json")
	bad("trailing data after the value", `{"x":1}}`, "jcs-json")
	bad("a second value", `{"x":1} {"y":2}`, "jcs-json")
}

// ---------------------------------------------------------------------------------------------------- JSON shapes

// MoveInput is a "can_move" input: two State numbers.
type MoveInput struct {
	From int32 `json:"from"`
	To   int32 `json:"to"`
}

// VerdictJSON is a Verdict (at as a decimal string: the vectors reach 2^64 − 1).
type VerdictJSON struct {
	State  int32  `json:"state"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// ProvenInput is a "proven" input: the verdicts in the order received.
type ProvenInput struct {
	Verdicts []VerdictJSON `json:"verdicts"`
}

// RowReceiptJSON is a RowReceipt: exactly one of submit and status.
type RowReceiptJSON struct {
	Submit *ReceiptJSON       `json:"submit,omitempty"`
	Status *StatusReceiptJSON `json:"status,omitempty"`
}

// BlockRowJSON is a BlockRow.
type BlockRowJSON struct {
	Chain            string           `json:"chain"`
	Block            string           `json:"block"`
	Height           uint64           `json:"height"`
	Announcer        string           `json:"announcer"`
	Group            string           `json:"group"`
	Submitter        string           `json:"submitter"`
	SubmissionDigest string           `json:"submission_digest"`
	Receipts         []RowReceiptJSON `json:"receipts"`
	ClaimSigned      bool             `json:"claim_signed"`
	ClaimState       int32            `json:"claim_state"`
	ClaimReason      string           `json:"claim_reason"`
}

// BlockRowInput is a "block_rows" input.
type BlockRowInput struct {
	Row        BlockRowJSON    `json:"row"`
	Versions   []AnnouncedJSON `json:"versions"`
	ExportedAt string          `json:"exported_at"` // a decimal string: the vectors reach 2^64 − 1
}

func provenToJSON(p snp07.ProvenState) obj {
	cs := []obj{}
	for _, c := range p.Conflicts {
		cs = append(cs, obj{"index": c.Index, "from": int32(c.From), "to": int32(c.To)})
	}
	return obj{"signed": p.Signed, "state": int32(p.State), "reason": p.Reason, "at": strconv.FormatUint(p.At, 10), "index": p.Index,
		"refused": p.Refused, "ignored": p.Ignored, "conflicts": cs}
}

func evalCanMove(raw json.RawMessage) (any, error) {
	in, err := decode[MoveInput](raw)
	if err != nil {
		return nil, err
	}
	return obj{"allowed": snp07.CanMove(snp07v1.State(in.From), snp07v1.State(in.To))}, nil
}

func evalProven(raw json.RawMessage) (any, error) {
	in, err := decode[ProvenInput](raw)
	if err != nil {
		return nil, err
	}
	vs := []snp07.Verdict{}
	for _, v := range in.Verdicts {
		at, err := strconv.ParseUint(v.At, 10, 64)
		if err != nil {
			return nil, err
		}
		vs = append(vs, snp07.Verdict{State: snp07v1.State(v.State), Reason: v.Reason, At: at})
	}
	return provenToJSON(snp07.Proven(vs)), nil
}

// BlockRowFromJSON converts a row.
func BlockRowFromJSON(j BlockRowJSON) *snp07.BlockRow {
	r := &snp07.BlockRow{Chain: j.Chain, Height: j.Height, Group: j.Group, ClaimSigned: j.ClaimSigned,
		ClaimState: snp07v1.State(j.ClaimState), ClaimReason: j.ClaimReason}
	copy(r.Block[:], MustHex(j.Block))
	copy(r.Announcer[:], MustHex(j.Announcer))
	copy(r.Submitter[:], MustHex(j.Submitter))
	copy(r.SubmissionDigest[:], MustHex(j.SubmissionDigest))
	for _, x := range j.Receipts {
		var rr snp07.RowReceipt
		if x.Submit != nil {
			rr.Submit = ReceiptFromJSON(*x.Submit)
		}
		if x.Status != nil {
			rr.Status = StatusReceiptFromJSON(*x.Status)
		}
		r.Receipts = append(r.Receipts, rr)
	}
	return r
}

func evalBlockRow(raw json.RawMessage) (any, error) {
	in, err := decode[BlockRowInput](raw)
	if err != nil {
		return nil, err
	}
	exp, err := strconv.ParseUint(in.ExportedAt, 10, 64)
	if err != nil {
		return nil, err
	}
	p, verr := snp07.VerifyBlockRow(BlockRowFromJSON(in.Row), AnnouncedFromJSON(in.Versions), exp)
	o := obj{"error": nullable(ErrName(verr)), "index": nil, "proven": nil}
	if re, ok := verr.(*snp07.RowError); ok {
		o["index"] = re.Index
		if re.Index < 0 {
			o["proven"] = provenToJSON(p)
		}
	} else if verr == nil {
		o["proven"] = provenToJSON(p)
	}
	return o, nil
}

// ---------------------------------------------------------------------------------------------------- generators

// The states by number, for the tables below.
const (
	sPending  = int32(snp07v1.State_STATE_PENDING)
	sAccepted = int32(snp07v1.State_STATE_ACCEPTED)
	sStale    = int32(snp07v1.State_STATE_STALE)
	sRejected = int32(snp07v1.State_STATE_REJECTED)
	sMatured  = int32(snp07v1.State_STATE_MATURED)
	sOrphaned = int32(snp07v1.State_STATE_ORPHANED)
)

func genCanMove(b *builder) {
	// The SNP-07 table written out by hand (never derived from CanMove): rows from, columns to, states 0–7.
	allowed := map[int32][]int32{
		sPending:  {sPending, sAccepted, sStale, sRejected, sMatured, sOrphaned},
		sAccepted: {sAccepted, sStale, sRejected, sMatured, sOrphaned},
		sStale:    {sAccepted, sStale, sRejected, sMatured, sOrphaned},
		sRejected: {sRejected},
		sMatured:  {sMatured},
		sOrphaned: {sOrphaned},
	}
	for from := int32(0); from <= 7; from++ {
		for to := int32(0); to <= 7; to++ {
			ok := false
			for _, t := range allowed[from] {
				ok = ok || t == to
			}
			b.add("can_move", fmt.Sprintf("%d → %d", from, to), MoveInput{From: from, To: to}, map[string]any{"allowed": ok})
		}
	}
}

func genProven(b *builder) {
	const t = uint64(1_800_000_000_000)
	v := func(s int32, reason string, at uint64) VerdictJSON {
		return VerdictJSON{State: s, Reason: reason, At: strconv.FormatUint(at, 10)}
	}
	add := func(name string, vs []VerdictJSON, signed bool, state int32, reason string, index int, refused, ignored []int, conflicts []obj) {
		w := map[string]any{"signed": signed, "state": state, "reason": reason, "index": index, "refused": refused, "ignored": ignored,
			"conflicts": conflicts}
		b.add("proven", name, ProvenInput{Verdicts: vs}, w)
	}
	none := []int{}
	noc := []obj{}
	add("no verdict: not signed", []VerdictJSON{}, false, 0, "", -1, none, none, noc)
	add("one pending", []VerdictJSON{v(sPending, "", t)}, true, sPending, "", 0, none, none, noc)
	add("pending → accepted → matured", []VerdictJSON{v(sPending, "", t), v(sAccepted, "", t+1000), v(sMatured, "", t+9000)},
		true, sMatured, "", 2, none, none, noc)
	add("accepted ↔ stale flips with reorgs", []VerdictJSON{v(sAccepted, "", t), v(sStale, "", t+5000), v(sAccepted, "", t+9000)},
		true, sAccepted, "", 2, none, none, noc)
	add("accepted → pending signed 10 s later: a conflict, accepted stands",
		[]VerdictJSON{v(sAccepted, "", t), v(sPending, "", t+10_000)}, true, sAccepted, "", 0, none, none,
		[]obj{{"index": 1, "from": sAccepted, "to": sPending}})
	add("rejected → accepted signed later: a conflict (rejected never flips)",
		[]VerdictJSON{v(sRejected, snp07.ReasonNodeRejected, t), v(sAccepted, "", t+60_000)}, true, sRejected, snp07.ReasonNodeRejected, 0,
		none, none, []obj{{"index": 1, "from": sRejected, "to": sAccepted}})
	add("matured → orphaned signed later: a conflict", []VerdictJSON{v(sMatured, "", t), v(sOrphaned, "", t+60_000)}, true, sMatured, "", 0,
		none, none, []obj{{"index": 1, "from": sMatured, "to": sOrphaned}})
	add("accepted → pending within 2 s (clock skew after a failover): ignored, no conflict",
		[]VerdictJSON{v(sAccepted, "", t+1500), v(sPending, "", t)}, true, sAccepted, "", 0, none, []int{1}, noc)
	add("accepted → pending exactly 2 s later: ignored (the slack is inclusive)",
		[]VerdictJSON{v(sAccepted, "", t), v(sPending, "", t+2000)}, true, sAccepted, "", 0, none, []int{1}, noc)
	add("accepted → pending 2.001 s later: a conflict",
		[]VerdictJSON{v(sAccepted, "", t), v(sPending, "", t+2001)}, true, sAccepted, "", 0, none, none,
		[]obj{{"index": 1, "from": sAccepted, "to": sPending}})
	add("a late arrival older by more than 2 s moves nothing (stale@+5 s, then accepted@0)",
		[]VerdictJSON{v(sStale, "", t+5000), v(sAccepted, "", t)}, true, sStale, "", 0, none, []int{1}, noc)
	add("older by exactly 2 s and allowed: it moves (arrival order within the slack)",
		[]VerdictJSON{v(sStale, "", t+2000), v(sAccepted, "", t)}, true, sAccepted, "", 1, none, none, noc)
	add("only a refusal: it stands", []VerdictJSON{v(sRejected, "block-malformed", t)}, true, sRejected, "block-malformed", 0, none, none, noc)
	add("a refusal then an answer from another endpoint: the answer stands, the refusal set aside",
		[]VerdictJSON{v(sRejected, "coinbase-mismatch", t), v(sAccepted, "", t+500)}, true, sAccepted, "", 1, []int{0}, none, noc)
	add("two refusals only: the first stands", []VerdictJSON{v(sRejected, "aux-root-mismatch", t), v(sRejected, "block-malformed", t+100)},
		true, sRejected, "aux-root-mismatch", 0, none, none, noc)
	add("a new reason on the same state stands (untracked)", []VerdictJSON{v(sAccepted, "", t), v(sAccepted, snp07.ReasonUntracked, t+3000)},
		true, sAccepted, snp07.ReasonUntracked, 1, none, none, noc)
	add("stale not-delivered → rejected node-rejected", []VerdictJSON{v(sStale, snp07.ReasonNotDelivered, t), v(sRejected, snp07.ReasonNodeRejected, t+4000)},
		true, sRejected, snp07.ReasonNodeRejected, 1, none, none, noc)
	add("the same receipt twice: one verdict, index of the latest", []VerdictJSON{v(sAccepted, "", t), v(sAccepted, "", t)},
		true, sAccepted, "", 1, none, none, noc)
	const m = uint64(math.MaxUint64)
	add("near 2^64: accepted@max−100, pending 1.9 s earlier — ignored (times saturate, never wrap)",
		[]VerdictJSON{v(sAccepted, "", m-100), v(sPending, "", m-2000)}, true, sAccepted, "", 0, none, []int{1}, noc)
	add("near 2^64: accepted@max−3000, pending@max — a conflict (signed 3 s later)",
		[]VerdictJSON{v(sAccepted, "", m-3000), v(sPending, "", m)}, true, sAccepted, "", 0, none, none,
		[]obj{{"index": 1, "from": sAccepted, "to": sPending}})
	add("at 2^64 − 1 both: an allowed move stands", []VerdictJSON{v(sAccepted, "", m), v(sMatured, "", m)}, true, sMatured, "", 1, none, none, noc)
}

// rowFixture is a row with its submit receipt and a status-receipt signer for it.
type rowFixture struct {
	row    BlockRowJSON
	submit *snp07v1.SubmitReceipt
	status func(state snp07v1.State, reason string, at uint64, f func(*snp07v1.StatusBody)) *snp07v1.StatusReceipt
}

func newRowFixture() rowFixture {
	fx := New(Default)
	blk := fx.Mine()
	submit := HonestReceipt(blk, fx)
	body := submit.GetBody()
	c := body.GetChains()[0]
	an, cl, rk := XOnly(Announcer), XOnly(Client), XOnly(ReceiptKey)
	row := BlockRowJSON{Chain: c.GetChain(), Block: hx(c.GetBlock()), Height: c.GetHeight(), Announcer: hx(an[:]), Group: Group,
		Submitter: hx(cl[:]), SubmissionDigest: hx(body.GetSubmissionDigest())}
	status := func(state snp07v1.State, reason string, at uint64, f func(*snp07v1.StatusBody)) *snp07v1.StatusReceipt {
		sb := &snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: an[:], Group: Group, Submitter: cl[:], Chain: c.GetChain(),
			Block: bytes.Clone(c.GetBlock()), Height: c.GetHeight(), State: state, Reason: reason, RecordedAt: at}
		if f != nil {
			f(sb)
		}
		r, err := snp07.SignStatus(sb, ReceiptKey)
		if err != nil {
			panic(err)
		}
		return r
	}
	return rowFixture{row: row, submit: submit, status: status}
}

func subJ(r *snp07v1.SubmitReceipt) RowReceiptJSON {
	j := ReceiptToJSON(r)
	return RowReceiptJSON{Submit: &j}
}

func statJ(r *snp07v1.StatusReceipt) RowReceiptJSON {
	j := StatusReceiptToJSON(r)
	return RowReceiptJSON{Status: &j}
}

func genBlockRows(b *builder) {
	f := newRowFixture()
	keys := AnnouncedVersions()
	exported := uint64(ReceivedAt + 3_600_000)
	add := func(name string, receipts []RowReceiptJSON, claimSigned bool, claimState int32, claimReason string, exp uint64, want map[string]any) {
		row := f.row
		row.Receipts, row.ClaimSigned, row.ClaimState, row.ClaimReason = receipts, claimSigned, claimState, claimReason
		b.add("block_rows", name, BlockRowInput{Row: row, Versions: keys, ExportedAt: strconv.FormatUint(exp, 10)}, want)
	}
	ok := func(state int32) map[string]any {
		return map[string]any{"error": nil, "index": nil, "proven": map[string]any{"signed": true, "state": state}}
	}
	fail := func(code string, index int) map[string]any { return map[string]any{"error": code, "index": index} }
	acc := snp07v1.State_STATE_ACCEPTED
	mat := snp07v1.State_STATE_MATURED
	st1 := f.status(acc, "", ReceivedAt+60_000, nil)
	st2 := f.status(mat, "", ReceivedAt+600_000, nil)
	add("the submit receipt alone: accepted, signed", []RowReceiptJSON{subJ(f.submit)}, true, sAccepted, "", exported, ok(sAccepted))
	add("submit, then status accepted, then matured: matured, signed", []RowReceiptJSON{subJ(f.submit), statJ(st1), statJ(st2)}, true,
		sMatured, "", exported, ok(sMatured))
	add("no receipt, claimed as the client's own word: holds, not signed", []RowReceiptJSON{}, false, 0, "", exported,
		map[string]any{"error": nil, "proven": map[string]any{"signed": false}})
	add("no receipt, claimed signed accepted: row-claim", []RowReceiptJSON{}, true, sAccepted, "", exported, fail("row-claim", -1))
	add("signed verdicts, claimed as own word: row-claim", []RowReceiptJSON{subJ(f.submit)}, false, sAccepted, "", exported, fail("row-claim", -1))
	add("claimed matured, the verdicts give accepted: row-claim", []RowReceiptJSON{subJ(f.submit), statJ(st1)}, true, sMatured, "", exported,
		fail("row-claim", -1))
	add("claimed accepted with another reason: row-claim", []RowReceiptJSON{subJ(f.submit)}, true, sAccepted, snp07.ReasonUntracked, exported,
		fail("row-claim", -1))
	{
		r := proto.Clone(st2).(*snp07v1.StatusReceipt)
		r.Body.State = snp07v1.State_STATE_ORPHANED
		add("a status receipt altered (matured → orphaned): receipt-sig", []RowReceiptJSON{subJ(f.submit), statJ(st1), statJ(r)}, true, sOrphaned, "",
			exported, fail("receipt-sig", 2))
	}
	other := f.status(acc, "", ReceivedAt+60_000, func(x *snp07v1.StatusBody) { x.Block[0] ^= 1 })
	add("a status receipt for another block (a replay): status-other", []RowReceiptJSON{subJ(f.submit), statJ(other)}, true, sAccepted, "",
		exported, fail("status-other", 1))
	otherH := f.status(acc, "", ReceivedAt+60_000, func(x *snp07v1.StatusBody) { x.Height++ })
	add("a status receipt at another height: status-other", []RowReceiptJSON{subJ(f.submit), statJ(otherH)}, true, sAccepted, "", exported,
		fail("status-other", 1))
	early := f.status(acc, "", ReceivedAt-2001, nil)
	add("a status receipt recorded 2.001 s before the first submit receipt: status-time", []RowReceiptJSON{subJ(f.submit), statJ(early)}, true,
		sAccepted, "", exported, fail("status-time", 1))
	edge := f.status(acc, "", ReceivedAt-2000, nil)
	add("recorded exactly 2 s before the first submit receipt: counts", []RowReceiptJSON{subJ(f.submit), statJ(edge)}, true, sAccepted, "",
		exported, ok(sAccepted))
	future := f.status(mat, "", exported+2001, nil)
	add("a status receipt recorded 2.001 s after the export: status-time", []RowReceiptJSON{subJ(f.submit), statJ(future)}, true, sMatured, "",
		exported, fail("status-time", 1))
	nearFuture := f.status(mat, "", exported+2000, nil)
	add("recorded exactly 2 s after the export: counts", []RowReceiptJSON{subJ(f.submit), statJ(nearFuture)}, true, sMatured, "", exported,
		ok(sMatured))
	add("a submit receipt received after the export + 2 s: receipt-time", []RowReceiptJSON{subJ(f.submit)}, true, sAccepted, "", ReceivedAt-2001,
		fail("receipt-time", 0))
	alone := f.status(acc, "", ReceivedAt-600_000, nil)
	add("a status receipt with no submit receipt: no lower bound, counts", []RowReceiptJSON{statJ(alone)}, true, sAccepted, "", exported,
		ok(sAccepted))
	{
		r := proto.Clone(f.submit).(*snp07v1.SubmitReceipt)
		r.Body.Group = "other"
		add("a submit receipt of another group: receipt-key (no version holds it)", []RowReceiptJSON{subJ(r)}, true, sAccepted, "", exported,
			fail("receipt-key", 0))
	}
	{
		row := f.row
		row.SubmissionDigest = hx(make([]byte, 32))
		row.Receipts, row.ClaimSigned, row.ClaimState = []RowReceiptJSON{subJ(f.submit)}, true, sAccepted
		b.add("block_rows", "a row naming another submission: receipt-other", BlockRowInput{Row: row, Versions: keys, ExportedAt: strconv.FormatUint(exported, 10)},
			fail("receipt-other", 0))
	}
	{
		row := f.row
		row.Height++
		row.Receipts, row.ClaimSigned, row.ClaimState = []RowReceiptJSON{subJ(f.submit)}, true, sAccepted
		b.add("block_rows", "a row at another height than its receipt signs: receipt-other", BlockRowInput{Row: row, Versions: keys, ExportedAt: strconv.FormatUint(exported, 10)},
			fail("receipt-other", 0))
	}
	{
		rk := XOnly(OtherKey)
		bad, err := snp07.SignStatus(&snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: st1.Body.Announcer, Group: Group,
			Submitter: st1.Body.Submitter, Chain: st1.Body.Chain, Block: st1.Body.Block, Height: st1.Body.Height, State: mat,
			RecordedAt: ReceivedAt + 60_000}, OtherKey)
		if err != nil {
			panic(err)
		}
		add("a status receipt signed by a key no version lists: receipt-key", []RowReceiptJSON{subJ(f.submit), statJ(bad)}, true, sMatured, "",
			exported, fail("receipt-key", 1))
	}
	back := f.status(snp07v1.State_STATE_PENDING, "", ReceivedAt+600_000, nil)
	add("a signed move back to pending 10 min later: a conflict, accepted stands (the row claims accepted)",
		[]RowReceiptJSON{subJ(f.submit), statJ(st1), statJ(back)}, true, sAccepted, "", exported,
		map[string]any{"error": nil, "proven": map[string]any{"signed": true, "state": sAccepted, "conflicts": []obj{{"index": 2, "from": sAccepted, "to": sPending}}}})
	add("neither kind in a row receipt: receipt-shape", []RowReceiptJSON{{}}, true, sAccepted, "", exported, fail("receipt-shape", 0))
	add("exported at 2^64 − 1: the upper bound saturates, the receipts count", []RowReceiptJSON{subJ(f.submit), statJ(st1)}, true, sAccepted, "",
		math.MaxUint64, ok(sAccepted))
	add("exported at 2^64 − 1000: the upper bound saturates, the receipts count", []RowReceiptJSON{subJ(f.submit), statJ(st1)}, true, sAccepted, "",
		math.MaxUint64-1000, ok(sAccepted))
	{
		// H5S5R1-SEC-01/ATT-03: a status receipt under another announcer — signed by a key that announcer's own version
		// lists, that version given to the verifier too — names another announcer than the row's: status-other.
		oa, ok2 := XOnly(OtherAnnoun), XOnly(OtherKey)
		fake, err := snp07.SignStatus(&snp07v1.StatusBody{ReceiptPubkey: ok2[:], Announcer: oa[:], Group: Group, Submitter: st1.Body.Submitter,
			Chain: st1.Body.Chain, Block: st1.Body.Block, Height: st1.Body.Height, State: mat, RecordedAt: ReceivedAt + 60_000}, OtherKey)
		if err != nil {
			panic(err)
		}
		row := f.row
		row.Receipts, row.ClaimSigned, row.ClaimState = []RowReceiptJSON{subJ(f.submit), statJ(fake)}, true, sMatured
		vs := append(append([]AnnouncedJSON{}, keys...), version(&oa, Service, "fake-version", 1_799_999_000, ok2))
		b.add("block_rows", "a status receipt under another announcer's own version (a forged \"signed by the NSP\"): status-other",
			BlockRowInput{Row: row, Versions: vs, ExportedAt: strconv.FormatUint(exported, 10)}, fail("status-other", 1))
		row.Announcer = hx(oa[:])
		row.Receipts = []RowReceiptJSON{statJ(fake)}
		b.add("block_rows", "the same receipt with the row's announcer swapped to the forger's: counts (the caller must bind the announcer)",
			BlockRowInput{Row: row, Versions: vs, ExportedAt: strconv.FormatUint(exported, 10)}, ok(sMatured))
	}
	{
		// H5S5R2-03: the window starts at the EARLIEST submit receipt (FirstReceived), whatever their order.
		lb := proto.Clone(f.submit.GetBody()).(*snp07v1.ReceiptBody) //nolint:forcetypeassert // a clone
		lb.ReceivedAt = ReceivedAt + 10_000
		later, err := snp07.SignReceipt(lb, ReceiptKey)
		if err != nil {
			panic(err)
		}
		mid := f.status(acc, "", ReceivedAt+1000, nil)
		add("two submit receipts, the later first: a status recorded 1 s after the earlier counts (the window starts at the earliest)",
			[]RowReceiptJSON{subJ(later), subJ(f.submit), statJ(mid)}, true, sAccepted, "", exported, ok(sAccepted))
	}
	otherSub := f.status(mat, "", ReceivedAt+60_000, func(x *snp07v1.StatusBody) { x.Submitter = append([]byte(nil), x.Submitter...); x.Submitter[0] ^= 1 })
	add("a status receipt of another submitter: status-other", []RowReceiptJSON{subJ(f.submit), statJ(otherSub)}, true, sMatured, "", exported,
		fail("status-other", 1))
	{
		row := f.row
		row.Announcer = hx(make([]byte, 32))
		row.Receipts, row.ClaimSigned, row.ClaimState = []RowReceiptJSON{subJ(f.submit)}, true, sAccepted
		b.add("block_rows", "a row naming no announcer: receipt-key", BlockRowInput{Row: row, Versions: keys, ExportedAt: strconv.FormatUint(exported, 10)},
			fail("receipt-key", 0))
	}
}
