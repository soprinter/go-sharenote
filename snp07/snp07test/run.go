package snp07test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// errNames names every error a vector expects, by a stable string an SDK in any language reports.
var errNames = []struct {
	name string
	err  error
}{
	{"id", snp07.ErrID}, {"token", snp07.ErrToken}, {"prev-block", snp07.ErrPrevBlock},
	{"branch-hash", snp07.ErrBranchHash}, {"branch-length", snp07.ErrBranchLength},
	{"extranonce-size", snp07.ErrExtranonce}, {"aux-header", snp07.ErrAuxHeader}, {"no-tree", snp07.ErrNoTree},
	{"chain-name", snp07.ErrChainName}, {"aux-duplicate", snp07.ErrAuxDuplicate},
	{"unknown-case", snp07.ErrUnknownCase}, {"unknown-base", snp07.ErrUnknownBase},
	{"unknown-ref", snp07.ErrUnknownRef}, {"first-not-full", snp07.ErrFirstNotFull},
	{"delta-chain", snp07.ErrDeltaChain},
	{"no-target", snp07.ErrNoTarget}, {"coinbase", snp07.ErrCoinbase}, {"commit-place", snp07.ErrCommitPlace},
	{"extranonce-place", snp07.ErrExtranonceIn}, {"marker", snp07.ErrMarker}, {"marker-edge", snp07.ErrMarkerEdge},
	{"tree-size", snp07.ErrTreeSize}, {"slot", snp07.ErrSlot}, {"aux-slot", snp07.ErrAuxSlot},
	{"aux-branch", snp07.ErrAuxBranch}, {"version", snp07.ErrVersion}, {"parent-chain", snp07.ErrParentChain},
	{"aux-chain", snp07.ErrAuxChain}, {"fee-terms", snp07.ErrFeeTerms}, {"no-payout", snp07.ErrNoPayout},
	{"value", snp07.ErrValue}, {"no-outputs", snp07.ErrNoOutputs}, {"payee", snp07.ErrPayee}, {"fee", snp07.ErrFee},
	{"fee-script", snp07.ErrFeeScript}, {"extra-output", snp07.ErrExtraOutput}, {"aux-scheme", snp07.ErrAuxScheme},
	{"aux-merkle", snp07.ErrAuxMerkle}, {"mask", snp07.ErrMask}, {"stale", snp07.ErrStale},
	{"receipt-shape", snp07.ErrReceiptShape}, {"receipt-sig", snp07.ErrReceiptSig},
	{"receipt-key", snp07.ErrReceiptKey}, {"receipt-other", snp07.ErrReceiptOther},
	{"adjust-body", snp07.ErrAdjustBody}, {"adjust-event", snp07.ErrAdjustEvent},
	{"adjust-signer", snp07.ErrAdjustSigner}, {"access-zap", snp07.ErrAccessZap},
	{"unmappable", snp07.ErrUnmappable}, {"overflow", snp07.ErrOverflow}, {"report", snp07.ErrReport},
	{"group", types.ErrGroupAlgorithm},
}

// ErrName is err's vector name; "" for nil; "other" for an error the table lacks.
func ErrName(err error) string {
	if err == nil {
		return ""
	}
	for _, e := range errNames {
		if errors.Is(err, e.err) {
			return e.name
		}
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
	"checks":       evalCheck,
	"decode":       evalDecode,
	"outputs":      evalOutputs,
	"fee_of":       evalFeeOf,
	"job":          evalJob,
	"block_checks": evalBlockCheck,
	"receipts":     evalReceipt,
	"reports":      evalReport,
	"auth":         evalAuth,
	"order_fit":    evalOrderFit,
	"credits":      evalCredits,
	"adjust":       evalAdjust,
	"adjust_check": evalAdjustCheck,
	"fold":         evalFold,
	"digest":       evalDigest,
	"zap":          evalZap,
	"refusals":     evalRefusal,
	"negotiation":  evalNegotiation,
	"tips":         evalTips,
}

// Sections returns the section names in file order.
func Sections() []string {
	return []string{"job", "checks", "decode", "outputs", "fee_of", "tips", "negotiation", "auth", "block_checks",
		"receipts", "reports", "order_fit", "credits", "adjust", "adjust_check", "fold", "digest", "zap", "refusals"}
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
	Messages []string   `json:"messages"`
	Terms    *TermsJSON `json:"terms"`
}

func evalDecode(raw json.RawMessage) (any, error) {
	in, err := decode[DecodeInput](raw)
	if err != nil {
		return nil, err
	}
	var s snp07.Stream
	out := []any{}
	for _, m := range in.Messages {
		var msg snp07v1.Template
		if err := proto.Unmarshal(MustHex(m), &msg); err != nil {
			out = append(out, obj{"error": "wire", "reopen": false, "template": nil, "check": nil})
			continue
		}
		t, err := s.Apply(&msg)
		o := obj{"error": nullable(ErrName(err)), "reopen": snp07.Reopens(err), "template": nil, "check": nil}
		if err == nil {
			o["template"] = TemplateToJSON(t)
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
	err = snp07.CheckOutputs(outs, MustHex(in.Payout), snp07.ChainFee{PPM: in.Fee.PPM, Script: MustHex(in.Fee.Script)}, in.Parent)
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
	Row    string `json:"row"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Value  int32  `json:"value"`
	Chain  string `json:"chain"`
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
	Now      int64           `json:"now"`
	Started  int64           `json:"started"`
	Seen     []string        `json:"seen"`
}

func evalAuth(raw json.RawMessage) (any, error) {
	in, err := decode[AuthInput](raw)
	if err != nil {
		return nil, err
	}
	var ev nip01.Event
	if err := json.Unmarshal(in.Event, &ev); err != nil {
		return nil, err
	}
	now := time.Unix(in.Now, 0)
	seen := nip98.NewSeenIDs(0)
	for _, id := range in.Seen {
		_ = seen.Use(id, now.Add(snp07.ReplayMemory), now)
	}
	a := snp07.AuthCheck{EndpointURL: in.Endpoint, Started: time.Unix(in.Started, 0), Seen: seen, Now: func() time.Time { return now }}
	key, r := a.Verify(&ev, in.Method, MustHex(in.Request))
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
	b := MustHex(in.Submission)
	if r := snp07.CheckSubmissionSize(len(b)); r != nil {
		return obj{"code": r.Code, "signable": false, "chains": []any{}}, nil
	}
	var m snp07v1.BlockSubmission
	if err := proto.Unmarshal(b, &m); err != nil {
		return obj{"code": snp07.CodeBlockMalformed, "signable": false, "chains": []any{}}, nil
	}
	bc, r := snp07.CheckBlock(TemplateFromJSON(in.Template), types.Default(), Algorithm, &m)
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

// SubmittedJSON is what a client sent.
type SubmittedJSON struct {
	Submitter  string `json:"submitter"`
	TemplateID string `json:"template_id"`
	Token      string `json:"token"`
	Blocks     []struct {
		Chain string `json:"chain"`
		Block string `json:"block"`
	} `json:"blocks"`
}

// ReceiptInput is a "receipts" input.
type ReceiptInput struct {
	Receipt   ReceiptJSON   `json:"receipt"`
	Keys      []KeyJSON     `json:"keys"`
	Submitted SubmittedJSON `json:"submitted"`
}

func evalReceipt(raw json.RawMessage) (any, error) {
	in, err := decode[ReceiptInput](raw)
	if err != nil {
		return nil, err
	}
	r := ReceiptFromJSON(in.Receipt)
	enc, encErr := snp07.ReceiptBytes(r.GetBody())
	s := snp07.Submitted{TemplateID: MustHex(in.Submitted.TemplateID), Token: MustHex(in.Submitted.Token)}
	copy(s.Submitter[:], MustHex(in.Submitted.Submitter))
	for _, b := range in.Submitted.Blocks {
		c := snp07.ChainBlock{Chain: types.ChainID(b.Chain)}
		copy(c.Block[:], MustHex(b.Block))
		s.Blocks = append(s.Blocks, c)
	}
	o := obj{"canonical": nil, "digest": nil, "valid": nullable(ErrName(snp07.VerifyReceipt(r, KeysFromJSON(in.Keys)))),
		"names": nullable(ErrName(snp07.ReceiptNames(r, &s)))}
	if encErr == nil {
		d := sha256.Sum256(enc)
		o["canonical"], o["digest"] = hx(enc), hx(d[:])
	}
	return o, nil
}

// ReportInput is a "reports" input.
type ReportInput struct {
	Event json.RawMessage `json:"event"`
	Keys  []KeyJSON       `json:"keys"`
}

func evalReport(raw json.RawMessage) (any, error) {
	in, err := decode[ReportInput](raw)
	if err != nil {
		return nil, err
	}
	var ev nip01.Event
	if err := json.Unmarshal(in.Event, &ev); err != nil {
		return nil, err
	}
	claim, err := snp07.VerifyBlockReport(&ev, KeysFromJSON(in.Keys), types.Default())
	return obj{"claim": nullable(claim), "valid": err == nil}, nil
}
