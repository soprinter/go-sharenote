package snp07test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// ErrName is err's vector name — its stable code (snp07.ErrorCode); "" for nil; "other" for an error snp07 did not
// return.
func ErrName(err error) string {
	if err == nil {
		return ""
	}
	if c := snp07.ErrorCode(err); c != "" {
		return c
	}
	return "other"
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// obj is a JSON object.
type obj = map[string]any

// Case is one vector: its name, input and expected outcome.
type Case struct {
	Case   string          `json:"case"`
	Input  json.RawMessage `json:"input"`
	Expect json.RawMessage `json:"expect"`
}

// evals maps a section to the function that computes its outcome from its input.
var evals = map[string]func(json.RawMessage) (any, error){
	"checks":           evalCheck,
	"decode":           evalDecode,
	"outputs":          evalOutputs,
	"fee_of":           evalFeeOf,
	"job":              evalJob,
	"block_checks":     evalBlockCheck,
	"receipts":         evalReceipt,
	"reports":          evalReport,
	"auth":             evalAuth,
	"order_fit":        evalOrderFit,
	"credits":          evalCredits,
	"adjust":           evalAdjust,
	"adjust_check":     evalAdjustCheck,
	"fold":             evalFold,
	"digest":           evalDigest,
	"zap":              evalZap,
	"refusals":         evalRefusal,
	"negotiation":      evalNegotiation,
	"tips":             evalTips,
	"heartbeat":        evalHeartbeat,
	"freshness":        evalFreshness,
	"late":             evalLate,
	"status_receipts":  evalStatusReceipt,
	"payment_receipts": evalPaymentReceipt,
	"can_move":         evalCanMove,
	"proven":           evalProven,
	"block_rows":       evalBlockRow,
	"jcs":              evalJCS,
	"transfer_request": evalTransferRequest,
}

// Sections returns the section names in file order.
func Sections() []string {
	return []string{"job", "checks", "decode", "outputs", "fee_of", "tips", "negotiation", "auth", "block_checks",
		"receipts", "reports", "order_fit", "credits", "adjust", "adjust_check", "fold", "digest", "zap", "refusals",
		"heartbeat", "freshness", "late", "status_receipts", "payment_receipts", "can_move", "proven", "block_rows", "jcs", "transfer_request"}
}

// Eval computes the outcome of one case of section.
func Eval(section string, input json.RawMessage) (any, error) {
	f, ok := evals[section]
	if !ok {
		return nil, fmt.Errorf("snp07test: no section %q", section)
	}
	return f(input)
}

// Run computes every case's outcome of a vector file: section → [{case, outcome}].
func Run(file []byte) (map[string]any, error) {
	var f map[string]json.RawMessage
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	out := obj{}
	for _, s := range Sections() {
		var cases []Case
		if err := json.Unmarshal(f[s], &cases); err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		res := []any{}
		for _, c := range cases {
			o, err := Eval(s, c.Input)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", s, c.Case, err)
			}
			res = append(res, obj{"case": c.Case, "outcome": o})
		}
		out[s] = res
	}
	return out, nil
}

func decode[T any](raw json.RawMessage) (T, error) {
	var v T
	err := json.Unmarshal(raw, &v)
	return v, err
}

// ---------------------------------------------------------------------------------------------------- checks

// CheckInput is a "checks" input.
type CheckInput struct {
	Template TemplateJSON `json:"template"`
	Terms    TermsJSON    `json:"terms"`
}

func evalCheck(raw json.RawMessage) (any, error) {
	in, err := decode[CheckInput](raw)
	if err != nil {
		return nil, err
	}
	v, err := snp07.Check(TemplateFromJSON(in.Template), TermsFromJSON(in.Terms, types.Default()))
	o := obj{"check": nil, "error": nullable(ErrName(err)), "version": nil}
	if err != nil {
		o["check"] = snp07.CheckOf(err)
	} else {
		o["version"] = v.ID
	}
	return o, nil
}

// DecodeInput is a "decode" input: a stream's messages, in wire bytes, each followed by the client checks against
// terms when it decodes (terms absent: not checked).
type DecodeInput struct {
	Messages  []string   `json:"messages"`
	Terms     *TermsJSON `json:"terms"`
	Requested []string   `json:"requested"` // the WorkRequest's features (absent: a v1 client)
	Share     *ShareJSON `json:"share"`     // a fixed share: each decoded template's submission of it (absent: none)
}

// ShareJSON is a share on a decoded template, as a "job" input names one without the template: the submission its
// header and coinbase make (Job.Submission, canonical bytes) is what an NSP's step 1 reads (P3R6-EXT-01).
type ShareJSON struct {
	Record     RecordJSON `json:"record"`
	Extranonce string     `json:"extranonce"`
	Nonce      uint32     `json:"nonce"`
	Group      string     `json:"group"`
}

// shareSubmission is the canonical submission of share on t (the template's own version and time), "" when no job
// can be made of it.
func shareSubmission(t *snp07.Template, share *ShareJSON) any {
	if share == nil {
		return nil
	}
	z, err := snp01.ParseZBit(share.Record.ZBit)
	if err != nil {
		return nil
	}
	rec := snp01.Record{Algorithm: share.Record.Algorithm, ZBit: z, Binding: MustHex(share.Record.Binding)}
	copy(rec.Identity[:], MustHex(share.Record.Identity))
	j, err := snp07.NewJob(t, rec)
	if err != nil {
		return nil
	}
	cb, err := j.Coinbase(MustHex(share.Extranonce))
	if err != nil {
		return nil
	}
	hdr, err := j.HeaderAt(j.MerkleRoot(cb), t.Version, t.Time, share.Nonce)
	if err != nil {
		return nil
	}
	b, err := snp07.SubmissionBytes(j.Submission(share.Group, cb, hdr))
	if err != nil {
		return nil
	}
	return hx(b)
}

func evalDecode(raw json.RawMessage) (any, error) {
	in, err := decode[DecodeInput](raw)
	if err != nil {
		return nil, err
	}
	s := snp07.Stream{Requested: in.Requested}
	out := []any{}
	for _, m := range in.Messages {
		var msg snp07v1.Template
		if err := proto.Unmarshal(MustHex(m), &msg); err != nil {
			out = append(out, obj{"error": "wire", "reopen": false, "template": nil, "check": nil, "template_digest": nil, "submission": nil})
			continue
		}
		t, err := s.Apply(&msg)
		o := obj{"error": nullable(ErrName(err)), "reopen": snp07.Reopens(err), "template": nil, "check": nil,
			"template_digest": nil, "submission": nil}
		if err == nil {
			o["template"] = TemplateToJSON(t)
			// What protojson cannot show (P3R6-EXT-01): the CheckedTemplate digest and the submission bytes, so a
			// decoder that kept an unknown AuxCommit field in either fails here.
			if d, err := snp07.TemplateDigestOf(t); err == nil {
				o["template_digest"] = hx(d[:])
			}
			o["submission"] = shareSubmission(t, in.Share)
			if in.Terms != nil {
				_, cerr := snp07.Check(t, TermsFromJSON(*in.Terms, types.Default()))
				o["check"] = nullable(ErrName(cerr))
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// OutJSON is a coinbase output; value a decimal string (it may pass 2^53).
type OutJSON struct {
	Value  string `json:"value"`
	Script string `json:"script"`
}

// OutputsInput is an "outputs" input.
type OutputsInput struct {
	Outputs []OutJSON `json:"outputs"`
	Payout  string    `json:"payout"`
	Fee     FeeJSON   `json:"fee"`
	Parent  bool      `json:"parent"`
	Segwit  bool      `json:"segwit"`
	Floor   string    `json:"floor"` // decimal; "0" = no floor
}

func evalOutputs(raw json.RawMessage) (any, error) {
	in, err := decode[OutputsInput](raw)
	if err != nil {
		return nil, err
	}
	var outs []snp02.TxOut
	for _, o := range in.Outputs {
		v, err := strconv.ParseUint(o.Value, 10, 64)
		if err != nil {
			return nil, err
		}
		outs = append(outs, snp02.TxOut{Value: v, Script: MustHex(o.Script)})
	}
	floor, err := strconv.ParseUint(in.Floor, 10, 64)
	if err != nil {
		return nil, err
	}
	err = snp07.CheckOutputs(outs, snp07.OutputRule{Payout: MustHex(in.Payout), Fee: snp07.ChainFee{PPM: in.Fee.PPM, Script: MustHex(in.Fee.Script)},
		Parent: in.Parent, Segwit: in.Segwit, Floor: floor})
	return obj{"error": nullable(ErrName(err))}, nil
}

// FeeOfInput is a "fee_of" input.
type FeeOfInput struct {
	Value string `json:"value"`
	PPM   uint32 `json:"ppm"`
}

func evalFeeOf(raw json.RawMessage) (any, error) {
	in, err := decode[FeeOfInput](raw)
	if err != nil {
		return nil, err
	}
	v, err := strconv.ParseUint(in.Value, 10, 64)
	if err != nil {
		return nil, err
	}
	return obj{"fee": strconv.FormatUint(snp07.FeeOf(v, in.PPM), 10)}, nil
}

// ---------------------------------------------------------------------------------------------------- job

// RecordJSON is a job record.
type RecordJSON struct {
	Algorithm string `json:"algorithm"`
	Identity  string `json:"identity"`
	ZBit      string `json:"zbit"`
	Binding   string `json:"binding"`
}

// JobInput is a "job" input: the job for record on template, the coinbase with extranonce and the header at
// version, time and nonce.
type JobInput struct {
	Template   TemplateJSON `json:"template"`
	Record     RecordJSON   `json:"record"`
	Extranonce string       `json:"extranonce"`
	Version    uint32       `json:"version"`
	Time       uint32       `json:"time"`
	Nonce      uint32       `json:"nonce"`
	Group      string       `json:"group"`
}

func evalJob(raw json.RawMessage) (any, error) {
	in, err := decode[JobInput](raw)
	if err != nil {
		return nil, err
	}
	t := TemplateFromJSON(in.Template)
	z, err := snp01.ParseZBit(in.Record.ZBit)
	if err != nil {
		return nil, err
	}
	rec := snp01.Record{Algorithm: in.Record.Algorithm, ZBit: z, Binding: MustHex(in.Record.Binding)}
	copy(rec.Identity[:], MustHex(in.Record.Identity))
	j, err := snp07.NewJob(t, rec)
	if err != nil {
		return nil, err
	}
	cb, err := j.Coinbase(MustHex(in.Extranonce))
	if err != nil {
		return nil, err
	}
	mr := j.MerkleRoot(cb)
	hdr, err := j.HeaderAt(mr, int32(in.Version), in.Time, in.Nonce)
	if err != nil {
		return nil, err
	}
	pw, cleared, err := t.Cleared(types.Default(), in.Record.Algorithm, &hdr)
	if err != nil {
		return nil, err
	}
	note, err := j.Note(cb, hdr)
	if err != nil {
		return nil, err
	}
	_, verr := snp01.Verify(note)
	sub := j.Submission(in.Group, cb, hdr)
	subBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(sub)
	if err != nil {
		return nil, err
	}
	cl := []any{}
	for _, c := range cleared {
		cl = append(cl, obj{"chain": string(c.Chain), "block": hx(c.Block[:]), "height": c.Height})
	}
	return obj{
		"zchain_hash": hx(j.ZChainHash[:]), "aux_root": hx(j.AuxRoot[:]), "commitment": hx(j.Commitment[:]),
		"coinbase": hx(cb), "merkle_root": hx(mr[:]), "header": hx(hdr[:]), "pow": hx(pw[:]), "cleared": cl,
		"note": hx(note), "note_valid": verr == nil, "submission": hx(subBytes),
	}, nil
}

// ---------------------------------------------------------------------------------------------------- tips

// EventJSON is a ChainEvent.
type EventJSON struct {
	Chain  string `json:"chain"`
	Kind   int32  `json:"kind"`
	Height uint64 `json:"height"`
	Block  string `json:"block"`
	Prev   string `json:"prev_block"`
	Header string `json:"header"`
	At     int64  `json:"at"` // unix seconds the client received it
}

// TipsInput is a "tips" input: events in order, then questions at a time.
type TipsInput struct {
	Parent string      `json:"parent"`
	Events []EventJSON `json:"events"`
	Ask    []struct {
		Chain string `json:"chain"`
		Prev  string `json:"prev_block"`
	} `json:"ask"`
	At int64 `json:"at"`
}

func evalTips(raw json.RawMessage) (any, error) {
	in, err := decode[TipsInput](raw)
	if err != nil {
		return nil, err
	}
	k := snp07.NewTipTracker(types.Default(), types.ChainID(in.Parent), Algorithm)
	for _, e := range in.Events {
		ev := &snp07v1.ChainEvent{Chain: e.Chain, Kind: snp07v1.ChainEvent_Kind(e.Kind), Height: e.Height,
			Block: MustHex(e.Block), PrevBlock: MustHex(e.Prev), Header: MustHex(e.Header)}
		if err := k.Apply(ev, time.Unix(e.At, 0)); err != nil {
			return nil, err
		}
	}
	m := []any{}
	for _, a := range in.Ask {
		var p [32]byte
		copy(p[:], MustHex(a.Prev))
		m = append(m, k.Mineable(types.ChainID(a.Chain), p))
	}
	return obj{"mineable": m, "reopen": k.NeedsReopen(time.Unix(in.At, 0))}, nil
}

// ---------------------------------------------------------------------------------------------------- negotiation

// NegotiationInput is a "negotiation" input: one row of the table and the value met.
type NegotiationInput struct {
	Row    string   `json:"row"`
	Code   string   `json:"code"`
	Reason string   `json:"reason"`
	Value  int32    `json:"value"`
	Chain  string   `json:"chain"`
	List   []string `json:"list"`
}

func evalNegotiation(raw json.RawMessage) (any, error) {
	in, err := decode[NegotiationInput](raw)
	if err != nil {
		return nil, err
	}
	var r any
	switch in.Row {
	case "omitted":
		r = snp07.OmittedReaction(snp07.Omitted{Code: in.Code, Reason: in.Reason})
	case "state":
		r = snp07.StateName(snp07v1.State(in.Value))
	case "event-kind":
		r = snp07.EventKindReaction(snp07v1.ChainEvent_Kind(in.Value))
	case "refusal":
		r = snp07.CodeReaction(in.Code)
	case "chain":
		_, ok := types.Default().Lookup(types.ChainID(in.Chain))
		r = snp07.ReactIgnore
		if ok {
			r = snp07.ReactAccepted
		}
	case "entitlement": // value: the AccountInfo field number set (0: none; 4 prepaid; 5 fee_only; another: unknown)
		info := &snp07v1.AccountInfo{}
		switch in.Value {
		case 4:
			info.Entitlement = &snp07v1.AccountInfo_Prepaid{Prepaid: &snp07v1.Prepaid{}}
		case 5:
			info.Entitlement = &snp07v1.AccountInfo_FeeOnly{FeeOnly: &snp07v1.FeeOnlyAccess{}}
		case 0:
		default:
			if err := proto.Unmarshal(unknownBytes(in.Value), info); err != nil {
				return nil, err
			}
		}
		r = snp07.EntitlementReaction(info)
	case "credit-source": // value: the CreditEntry field number set (2 zap, 3 manual, 4 adjustment; 0 none; another unknown)
		c := &snp07v1.CreditEntry{}
		switch in.Value {
		case 2:
			c.Source = &snp07v1.CreditEntry_Zap{Zap: &snp07v1.ZapCredit{}}
		case 3:
			c.Source = &snp07v1.CreditEntry_Manual{Manual: &snp07v1.ManualCredit{}}
		case 4:
			c.Source = &snp07v1.CreditEntry_Adjustment{Adjustment: &snp07v1.AdjustmentCredit{}}
		case 0:
		default:
			if err := proto.Unmarshal(unknownBytes(in.Value), c); err != nil {
				return nil, err
			}
		}
		r = snp07.CreditSourceReaction(c)
	case "held-reason":
		r = snp07.HeldReasonReaction(snp07v1.HeldReason(in.Value))
	case "manual-reason":
		r = snp07.CreditReasonReaction(in.Reason, false)
	case "adjustment-reason":
		r = snp07.CreditReasonReaction(in.Reason, true)
	case "block-reason":
		r = snp07.BlockReasonReaction(in.Reason)
	case "feature-list": // list: a signed WorkRequest.features
		r = snp07.ParseFeatureList(in.List)
	case "features": // code: the snp-features header
		f := snp07.ParseFeatures(in.Code)
		if f == nil {
			f = []string{}
		}
		r = f
	default:
		return nil, fmt.Errorf("row %q", in.Row)
	}
	return obj{"reaction": r}, nil
}

// ---------------------------------------------------------------------------------------------------- auth

// AuthInput is an "auth" input: one call as the NSP receives it, after the events in seen were accepted.
type AuthInput struct {
	Endpoint string          `json:"endpoint"`
	Method   string          `json:"method"`
	Request  string          `json:"request"`
	Event    json.RawMessage `json:"event"`
	Header   string          `json:"header,omitempty"` // the authorization value as sent: read with ReadAuthHeader, event unset
	Now      int64           `json:"now"`
	Started  int64           `json:"started"`
	// StartedMs, when set, is the start in unix ms (a start with a fraction of a second); Highest, when set, the
	// highest created_at accepted before it: the start bound is StartAfter(start, highest) (SNP-07 §Auth).
	StartedMs int64 `json:"started_ms,omitempty"`
	Highest   int64 `json:"highest,omitempty"`
	// HighestOther: Highest is another key's (it holds back only that key).
	HighestOther bool     `json:"highest_other,omitempty"`
	Seen         []string `json:"seen"`
}

func evalAuth(raw json.RawMessage) (any, error) {
	in, err := decode[AuthInput](raw)
	if err != nil {
		return nil, err
	}
	var evp *nip01.Event
	if in.Header != "" {
		evp, _ = snp07.ReadAuthHeader(in.Header) // a header no SNP reader takes: no event, why header
	} else if len(in.Event) != 0 && string(in.Event) != "null" { // neither a header nor an event: no value at all
		var ev nip01.Event
		if err := json.Unmarshal(in.Event, &ev); err != nil {
			return nil, err
		}
		evp = &ev
	}
	pub := ""
	if evp != nil {
		pub = evp.PubKey
	}
	now := time.Unix(in.Now, 0)
	guard := snp07.NewReplayGuard(0, nil)
	for _, id := range in.Seen {
		_ = guard.Use(pub, id, now.Add(snp07.ReplayMemory), now)
	}
	started := time.Unix(in.Started, 0)
	if in.StartedMs != 0 {
		started = time.UnixMilli(in.StartedMs)
	}
	a := snp07.AuthCheck{EndpointURL: in.Endpoint, Started: started, Replay: guard, Now: func() time.Time { return now }}
	if in.Highest != 0 { // the highest created_at accepted before the start: this event's key's, or another key's
		a.HighestBefore = func(k string) int64 {
			if in.HighestOther || k != pub {
				return 0
			}
			return in.Highest
		}
	}
	key, r := a.Verify(evp, in.Method, MustHex(in.Request))
	o := obj{"key": nullable(key), "code": nil, "why": nil, "payload": snp07.PayloadHash(MustHex(in.Request))}
	if r != nil {
		o["code"], o["why"] = r.Code, nullable(r.Metadata["why"])
	}
	return o, nil
}

// ---------------------------------------------------------------------------------------------------- blocks

// BlockCheckInput is a "block_checks" input: the template the NSP holds and a submission's wire bytes.
type BlockCheckInput struct {
	Template   TemplateJSON `json:"template"`
	Submission string       `json:"submission"`
}

func evalBlockCheck(raw json.RawMessage) (any, error) {
	in, err := decode[BlockCheckInput](raw)
	if err != nil {
		return nil, err
	}
	m, r := snp07.ReadSubmission(MustHex(in.Submission)) // step 1: size, then the canonical bytes (P3F4-1)
	if r != nil {
		return obj{"code": r.Code, "signable": false, "chains": []any{}}, nil
	}
	bc, r := snp07.CheckBlock(TemplateFromJSON(in.Template), types.Default(), Algorithm, m)
	chains := []any{}
	for _, c := range bc.Chains {
		chains = append(chains, obj{"chain": string(c.Chain), "block": hx(c.Block[:]), "height": c.Height, "reason": nullable(c.Reason)})
	}
	o := obj{"code": nil, "signable": false, "chains": chains}
	if r != nil {
		o["code"], o["signable"] = r.Code, r.Signable()
	}
	return o, nil
}

// ---------------------------------------------------------------------------------------------------- receipts

// SubmittedJSON is what a client sent and its own check of it (OwnCheck): times in unix ms on the NSP's clock;
// refusal "" when its own check refuses nothing.
type SubmittedJSON struct {
	ReceiptPubkey    string           `json:"receipt_pubkey"` // the called endpoint's announced key (P3F7-7)
	Submitter        string           `json:"submitter"`
	Announcer        string           `json:"announcer"`
	Group            string           `json:"group"`
	TemplateID       string           `json:"template_id"`
	TemplateDigest   string           `json:"template_digest"`
	SubmissionDigest string           `json:"submission_digest"`
	Token            string           `json:"token"`
	Blocks           []SubmittedBlock `json:"blocks"`
	Refusal          string           `json:"refusal"`
	SentAt           uint64           `json:"sent_at"`
	AnsweredAt       uint64           `json:"answered_at"`
}

// SubmittedBlock is one chain the header clears, with its height and its reason under the client's own check.
type SubmittedBlock struct {
	Chain  string `json:"chain"`
	Block  string `json:"block"`
	Height uint64 `json:"height"`
	Reason string `json:"reason"`
}

// ReceiptInput is a "receipts" input.
type ReceiptInput struct {
	Receipt   ReceiptJSON     `json:"receipt"`
	Versions  []AnnouncedJSON `json:"versions"`
	Submitted SubmittedJSON   `json:"submitted"`
}

func evalReceipt(raw json.RawMessage) (any, error) {
	in, err := decode[ReceiptInput](raw)
	if err != nil {
		return nil, err
	}
	r := ReceiptFromJSON(in.Receipt)
	enc, encErr := snp07.ReceiptBytes(r.GetBody())
	s := snp07.Submitted{Group: in.Submitted.Group, TemplateID: MustHex(in.Submitted.TemplateID), Token: MustHex(in.Submitted.Token),
		Refusal: in.Submitted.Refusal, SentAt: in.Submitted.SentAt, AnsweredAt: in.Submitted.AnsweredAt}
	copy(s.ReceiptPubkey[:], MustHex(in.Submitted.ReceiptPubkey))
	copy(s.Submitter[:], MustHex(in.Submitted.Submitter))
	copy(s.Announcer[:], MustHex(in.Submitted.Announcer))
	copy(s.TemplateDigest[:], MustHex(in.Submitted.TemplateDigest))
	copy(s.SubmissionDigest[:], MustHex(in.Submitted.SubmissionDigest))
	for _, b := range in.Submitted.Blocks {
		c := snp07.ChainBlock{Chain: types.ChainID(b.Chain), Height: b.Height, Reason: b.Reason}
		copy(c.Block[:], MustHex(b.Block))
		s.Blocks = append(s.Blocks, c)
	}
	o := obj{"canonical": nil, "digest": nil, "valid": nullable(ErrName(snp07.VerifyReceipt(r, AnnouncedFromJSON(in.Versions)))),
		"names": nullable(ErrName(snp07.ReceiptNames(r, &s)))}
	if encErr == nil {
		d := sha256.Sum256(enc)
		o["canonical"], o["digest"] = hx(enc), hx(d[:])
	}
	return o, nil
}

// ReportInput is a "reports" input: one report event, or several (judged together by Judge), under the reader's
// main-chain view (ChainView: a block not listed is unknown).
type ReportInput struct {
	Event     json.RawMessage   `json:"event"`
	Events    []json.RawMessage `json:"events"`
	Versions  []AnnouncedJSON   `json:"versions"`
	Against   string            `json:"against"` // with events: the announcer whose count is asked
	ChainView []LandedJSON      `json:"chain_view"`
}

// LandedJSON is one block of a reader's main-chain view: landed "yes" (in the main chain) or "no" (another block holds
// its height); a block not listed is unknown.
type LandedJSON struct {
	Chain  string `json:"chain"`
	Block  string `json:"block"` // raw byte order, as a claim's block
	Landed string `json:"landed"`
}

// ChainViewOf is the ChainView a reports input describes.
func ChainViewOf(in []LandedJSON) snp07.ChainView {
	m := map[string]snp07.Landed{}
	for _, l := range in {
		v := snp07.LandedUnknown
		switch l.Landed {
		case "yes":
			v = snp07.LandedYes
		case "no":
			v = snp07.LandedNo
		}
		m[l.Chain+"/"+l.Block] = v
	}
	return func(chain types.ChainID, block [32]byte) snp07.Landed { return m[string(chain)+"/"+hx(block[:])] }
}

func reportOutcome(raw json.RawMessage, versions []snp07.AnnouncedVersion, view snp07.ChainView) (obj, *snp07.VerifiedReport, error) {
	ev, err := snp01.ReadEvent(raw)
	if err != nil {
		return nil, nil, err
	}
	r, err := snp07.VerifyBlockReport(&ev, versions, types.Default())
	o := obj{"valid": err == nil, "why": nullable(ErrName(err)), "claim_backed": !errors.Is(err, snp07.ErrReportClaim), "claims": nil,
		"unknown_claims": nil, "receipt_digest": nil, "author_is_submitter": nil,
		"unknown_version": errors.Is(err, snp07.ErrReceiptVersion) || errors.Is(err, snp07.ErrClaimVersion)}
	if err != nil {
		return o, nil, nil
	}
	cl, uc := []any{}, []any{}
	for _, c := range r.Claims {
		cl = append(cl, obj{"chain": string(c.Chain), "block": hx(c.Block[:]), "claim": c.Claim, "state": c.State.String(),
			"delivered": c.Delivered, "still_held": c.StillHeld,
			"standing": string(c.Standing(view)), "text": c.Text(view)})
	}
	for _, c := range r.Unknown {
		uc = append(uc, obj{"chain": string(c.Chain), "block": hx(c.Block[:]), "claim": c.Claim})
	}
	o["claims"], o["unknown_claims"], o["receipt_digest"], o["author_is_submitter"] = cl, uc, hx(r.ReceiptDigest[:]), r.AuthorIsSubmitter
	return o, &r, nil
}

func evalReport(raw json.RawMessage) (any, error) {
	in, err := decode[ReportInput](raw)
	if err != nil {
		return nil, err
	}
	versions := AnnouncedFromJSON(in.Versions)
	view := ChainViewOf(in.ChainView)
	if in.Events == nil {
		o, _, err := reportOutcome(in.Event, versions, view)
		return o, err
	}
	var reps []snp07.VerifiedReport
	valid := []any{}
	for _, e := range in.Events {
		_, r, err := reportOutcome(e, versions, view)
		if err != nil {
			return nil, err
		}
		if r != nil {
			reps = append(reps, *r)
		}
		valid = append(valid, r != nil)
	}
	j := snp07.Judge(reps, view) // pure: the reports in any order, re-run whenever the view changes (P3F6-3)
	blocks := []any{}
	for _, b := range j {
		blocks = append(blocks, obj{"announcer": hx(b.Announcer[:]), "chain": string(b.Claim.Chain), "block": hx(b.Claim.Block[:]),
			"claim": b.Claim.Claim, "receipt_digest": hx(b.ReceiptDigest[:]), "standing": string(b.Standing), "text": b.Text})
	}
	var an [32]byte
	copy(an[:], MustHex(in.Against))
	return obj{"valid": valid, "blocks": blocks, "against": j.Against(an), "handed_on": j.Count(an, snp07.StandingHandedOn),
		"unconfirmed": j.Count(an, snp07.StandingUnconfirmed), "unverified": j.Count(an, snp07.StandingUnverified),
		"landed": j.Count(an, snp07.StandingLanded)}, nil
}

// unknownBytes is a message holding only field n, an empty length-delimited value: a case or field this reader does
// not know.
func unknownBytes(n int32) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, protowire.Number(n), protowire.BytesType), nil)
}
