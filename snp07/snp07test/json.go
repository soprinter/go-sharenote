package snp07test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// The JSON shapes of the vector file: bytes are lowercase hex, hashes in raw byte order unless a field says
// "display", integers JSON numbers (all below 2^53) unless a field is a decimal string.

// TreeJSON is an AuxTree.
type TreeJSON struct {
	TreeSize    uint32   `json:"tree_size"`
	MerkleNonce uint32   `json:"merkle_nonce"`
	Slot        uint32   `json:"slot"`
	AuxBranch   []string `json:"aux_branch"`
}

// AuxJSON is an AuxCommit.
type AuxJSON struct {
	Chain          string   `json:"chain"`
	Scheme         int32    `json:"scheme"`
	Slot           uint32   `json:"slot"`
	Height         uint64   `json:"height"`
	Header         string   `json:"header"`
	Coinbase       string   `json:"coinbase"`
	CoinbaseBranch []string `json:"coinbase_branch"`
	Handle         string   `json:"handle"`
}

// OmittedJSON is an Omitted entry.
type OmittedJSON struct {
	Chain  string `json:"chain"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Since  uint64 `json:"since"`
}

// TemplateJSON is a resolved template.
type TemplateJSON struct {
	ID             string        `json:"id"`
	Token          string        `json:"token"`
	Announcement   string        `json:"announcement"`
	Chain          string        `json:"chain"`
	Handle         string        `json:"handle"`
	Height         uint64        `json:"height"`
	Version        uint32        `json:"version"`
	PrevBlock      string        `json:"prev_block"`
	Time           uint32        `json:"time"`
	Bits           uint32        `json:"bits"`
	VersionMask    uint32        `json:"version_mask"`
	Clean          bool          `json:"clean"`
	CoinbaseHead   string        `json:"coinbase_head"`
	CoinbaseMiddle string        `json:"coinbase_middle"`
	CoinbaseTail   string        `json:"coinbase_tail"`
	ExtranonceSize int           `json:"extranonce_size"`
	CoinbaseBranch []string      `json:"coinbase_branch"`
	Tree           TreeJSON      `json:"tree"`
	Aux            []AuxJSON     `json:"aux"`
	Omitted        []OmittedJSON `json:"omitted"`
	Features       []string      `json:"features"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func hashes(b snp02.Branch) []string {
	out := []string{}
	for _, h := range b.Hashes() {
		out = append(out, hx(h[:]))
	}
	return out
}

func unhashes(hs []string) snp02.Branch {
	b := snp02.Branch{}
	for _, h := range hs {
		b = append(b, MustHex(h)...)
	}
	return b
}

// AuxToJSON converts an AuxCommit.
func AuxToJSON(a *snp07.AuxCommit) AuxJSON {
	return AuxJSON{Chain: string(a.Chain), Scheme: int32(a.Scheme), Slot: a.Slot, Height: a.Height,
		Header: hx(a.Header[:]), Coinbase: hx(a.Coinbase), CoinbaseBranch: hashes(a.CoinbaseBranch), Handle: hx(a.Handle)}
}

// AuxFromJSON converts back.
func AuxFromJSON(j AuxJSON) snp07.AuxCommit {
	a := snp07.AuxCommit{Chain: types.ChainID(j.Chain), Scheme: types.MergeScheme(j.Scheme), Slot: j.Slot,
		Height: j.Height, Coinbase: MustHex(j.Coinbase), CoinbaseBranch: unhashes(j.CoinbaseBranch), Handle: MustHex(j.Handle)}
	copy(a.Header[:], MustHex(j.Header))
	return a
}

// TemplateToJSON converts a template.
func TemplateToJSON(t *snp07.Template) TemplateJSON {
	j := TemplateJSON{ID: hx(t.ID), Token: hx(t.Token), Announcement: t.Announcement, Chain: string(t.Chain),
		Handle: hx(t.Handle), Height: t.Height, Version: uint32(t.Version), PrevBlock: hx(t.PrevBlock[:]), Time: t.Time,
		Bits: t.Bits, VersionMask: t.VersionMask, Clean: t.Clean, CoinbaseHead: hx(t.CoinbaseHead),
		CoinbaseMiddle: hx(t.CoinbaseMiddle), CoinbaseTail: hx(t.CoinbaseTail), ExtranonceSize: t.ExtranonceSize,
		CoinbaseBranch: hashes(t.CoinbaseBranch),
		Tree: TreeJSON{TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce, Slot: t.Tree.Slot,
			AuxBranch: hashes(t.Tree.AuxBranch)},
		Aux: []AuxJSON{}, Omitted: []OmittedJSON{}, Features: append([]string{}, t.Features...),
	}
	for i := range t.Aux {
		j.Aux = append(j.Aux, AuxToJSON(&t.Aux[i]))
	}
	for _, o := range t.Omitted {
		j.Omitted = append(j.Omitted, OmittedJSON{Chain: string(o.Chain), Code: o.Code, Reason: o.Reason, Since: o.Since})
	}
	return j
}

// TemplateFromJSON converts back (no shape checks: vectors hold templates that decoded).
func TemplateFromJSON(j TemplateJSON) *snp07.Template {
	t := &snp07.Template{ID: MustHex(j.ID), Token: MustHex(j.Token), Announcement: j.Announcement,
		Chain: types.ChainID(j.Chain), Handle: MustHex(j.Handle), Height: j.Height, Version: int32(j.Version),
		Time: j.Time, Bits: j.Bits, VersionMask: j.VersionMask, Clean: j.Clean, CoinbaseHead: MustHex(j.CoinbaseHead),
		CoinbaseMiddle: MustHex(j.CoinbaseMiddle), CoinbaseTail: MustHex(j.CoinbaseTail),
		ExtranonceSize: j.ExtranonceSize, CoinbaseBranch: unhashes(j.CoinbaseBranch),
		Tree: snp07.AuxTree{TreeSize: j.Tree.TreeSize, MerkleNonce: j.Tree.MerkleNonce, Slot: j.Tree.Slot,
			AuxBranch: unhashes(j.Tree.AuxBranch)},
		Features: j.Features,
	}
	copy(t.PrevBlock[:], MustHex(j.PrevBlock))
	for _, a := range j.Aux {
		t.Aux = append(t.Aux, AuxFromJSON(a))
	}
	for _, o := range j.Omitted {
		t.Omitted = append(t.Omitted, snp07.Omitted{Chain: types.ChainID(o.Chain), Code: o.Code, Reason: o.Reason, Since: o.Since})
	}
	return t
}

// FeeJSON is a ChainFee.
type FeeJSON struct {
	PPM    uint32 `json:"ppm"`
	Script string `json:"script"`
}

// VersionTermsJSON is a VersionTerms.
type VersionTermsJSON struct {
	ID     string             `json:"id"`
	Parent string             `json:"parent"`
	Aux    []string           `json:"aux"`
	Fees   map[string]FeeJSON `json:"fees"`
}

// TipJSON is a chain's tip view: the viewed tip and the blocks the client knows.
type TipJSON struct {
	Tip    string   `json:"tip"`
	Known  []string `json:"known"`
	Height *uint64  `json:"height,omitempty"` // the viewed tip's height, when the view knows it
}

// TermsJSON is a client's Terms: the accepted version, the newer versions auto-acceptable from it, the payouts and
// the tip view per chain (absent: the check of that chain passes).
type TermsJSON struct {
	Accepted   VersionTermsJSON   `json:"accepted"`
	AutoAccept []VersionTermsJSON `json:"auto_accept"`
	Payouts    map[string]string  `json:"payouts"`
	Tips       map[string]TipJSON `json:"tips"`
}

func vtToJSON(v snp07.VersionTerms) VersionTermsJSON {
	j := VersionTermsJSON{ID: v.ID, Parent: string(v.Parent), Aux: []string{}, Fees: map[string]FeeJSON{}}
	for _, a := range v.Aux {
		j.Aux = append(j.Aux, string(a))
	}
	for c, f := range v.Fees {
		j.Fees[string(c)] = FeeJSON{PPM: f.PPM, Script: hx(f.Script)}
	}
	return j
}

func vtFromJSON(j VersionTermsJSON) snp07.VersionTerms {
	v := snp07.VersionTerms{ID: j.ID, Parent: types.ChainID(j.Parent), Fees: map[types.ChainID]snp07.ChainFee{}}
	for _, a := range j.Aux {
		v.Aux = append(v.Aux, types.ChainID(a))
	}
	for c, f := range j.Fees {
		v.Fees[types.ChainID(c)] = snp07.ChainFee{PPM: f.PPM, Script: MustHex(f.Script)}
	}
	return v
}

// TermsToJSON converts terms (AutoAccept as the listed versions).
func TermsToJSON(t *snp07.Terms, auto []snp07.VersionTerms, tips map[string]TipJSON) TermsJSON {
	j := TermsJSON{Accepted: vtToJSON(t.Accepted), AutoAccept: []VersionTermsJSON{}, Payouts: map[string]string{}, Tips: tips}
	if j.Tips == nil {
		j.Tips = map[string]TipJSON{}
	}
	for _, a := range auto {
		j.AutoAccept = append(j.AutoAccept, vtToJSON(a))
	}
	for c, s := range t.Payouts {
		j.Payouts[string(c)] = hx(s)
	}
	return j
}

// StaticTips is a TipView from a TipJSON per chain.
type StaticTips map[string]TipJSON

// Mineable is the tip rule over the static view.
func (s StaticTips) Mineable(chain types.ChainID, prev [32]byte) bool {
	t, ok := s[string(chain)]
	if !ok {
		return true
	}
	p := hx(prev[:])
	if p == t.Tip {
		return true
	}
	for _, k := range t.Known {
		if k == p {
			return false
		}
	}
	return true
}

// NextHeight is the height a template on prev must carry: the tip's height + 1 when prev is the tip and the view
// knows its height (snp07.TipHeights).
func (s StaticTips) NextHeight(chain types.ChainID, prev [32]byte) (uint64, bool) {
	t, ok := s[string(chain)]
	if !ok || t.Height == nil || hx(prev[:]) != t.Tip {
		return 0, false
	}
	return *t.Height + 1, true
}

// TermsFromJSON converts back.
func TermsFromJSON(j TermsJSON, reg *types.Registry) *snp07.Terms {
	t := &snp07.Terms{Accepted: vtFromJSON(j.Accepted), Payouts: map[types.ChainID][]byte{}, Registry: reg,
		Tips: StaticTips(j.Tips)}
	auto := map[string]snp07.VersionTerms{}
	for _, a := range j.AutoAccept {
		auto[a.ID] = vtFromJSON(a)
	}
	t.AutoAccept = func(id string) (snp07.VersionTerms, bool) { v, ok := auto[id]; return v, ok }
	for c, s := range j.Payouts {
		t.Payouts[types.ChainID(c)] = MustHex(s)
	}
	return t
}

// ChainResultJSON is a ChainResult.
type ChainResultJSON struct {
	Chain     string `json:"chain"`
	Block     string `json:"block"`
	Height    uint64 `json:"height"`
	State     int32  `json:"state"`
	Reason    string `json:"reason"`
	Delivered bool   `json:"delivered"`
	TipHeight uint64 `json:"tip_height"`
	Unknown   string `json:"unknown,omitempty"` // unknown fields' wire bytes, appended to the message
}

// ReceiptJSON is a SubmitReceipt.
type ReceiptJSON struct {
	InstanceID       string            `json:"instance_id"`
	ReceiptPubkey    string            `json:"receipt_pubkey"`
	Announcer        string            `json:"announcer"`
	Group            string            `json:"group"`
	Submitter        string            `json:"submitter"`
	TemplateID       string            `json:"template_id"`
	TokenDigest      string            `json:"token_digest"`
	ReceivedAt       uint64            `json:"received_at"`
	Chains           []ChainResultJSON `json:"chains"`
	JournalSeq       uint64            `json:"journal_seq"`
	TemplateDigest   string            `json:"template_digest"`
	SubmissionDigest string            `json:"submission_digest"`
	Sig              string            `json:"sig"`
	Unknown          string            `json:"unknown,omitempty"` // unknown fields' wire bytes, appended to the body
}

// ReceiptToJSON converts a receipt.
func ReceiptToJSON(r *snp07v1.SubmitReceipt) ReceiptJSON {
	b := r.GetBody()
	j := ReceiptJSON{InstanceID: b.GetInstanceId(), ReceiptPubkey: hx(b.GetReceiptPubkey()), Announcer: hx(b.GetAnnouncer()),
		Group: b.GetGroup(), Submitter: hx(b.GetSubmitter()), TemplateID: hx(b.GetTemplateId()),
		TokenDigest: hx(b.GetTokenDigest()), ReceivedAt: b.GetReceivedAt(), JournalSeq: b.GetJournalSeq(),
		TemplateDigest: hx(b.GetTemplateDigest()), SubmissionDigest: hx(b.GetSubmissionDigest()), Sig: hx(r.GetSig()), Chains: []ChainResultJSON{}, Unknown: hx(b.ProtoReflect().GetUnknown())}
	for _, c := range b.GetChains() {
		j.Chains = append(j.Chains, ChainResultJSON{Chain: c.GetChain(), Block: hx(c.GetBlock()), Height: c.GetHeight(),
			State: int32(c.GetState()), Reason: c.GetReason(), Delivered: c.GetDelivered(), TipHeight: c.GetTipHeight(),
			Unknown: hx(c.ProtoReflect().GetUnknown())})
	}
	return j
}

// ReceiptFromJSON converts back.
func ReceiptFromJSON(j ReceiptJSON) *snp07v1.SubmitReceipt {
	b := &snp07v1.ReceiptBody{InstanceId: j.InstanceID, ReceiptPubkey: MustHex(j.ReceiptPubkey), Announcer: MustHex(j.Announcer),
		Group: j.Group, Submitter: MustHex(j.Submitter), TemplateId: MustHex(j.TemplateID), TokenDigest: MustHex(j.TokenDigest),
		ReceivedAt: j.ReceivedAt, JournalSeq: j.JournalSeq, TemplateDigest: MustHex(j.TemplateDigest),
		SubmissionDigest: MustHex(j.SubmissionDigest)}
	for _, c := range j.Chains {
		cr := &snp07v1.ChainResult{Chain: c.Chain, Block: MustHex(c.Block), Height: c.Height,
			State: snp07v1.State(c.State), Reason: c.Reason, Delivered: c.Delivered, TipHeight: c.TipHeight}
		if c.Unknown != "" {
			cr.ProtoReflect().SetUnknown(MustHex(c.Unknown))
		}
		b.Chains = append(b.Chains, cr)
	}
	if j.Unknown != "" {
		b.ProtoReflect().SetUnknown(MustHex(j.Unknown))
	}
	return &snp07v1.SubmitReceipt{Body: b, Sig: MustHex(j.Sig)}
}

// AnnouncedJSON is an AnnouncedVersion.
type AnnouncedJSON struct {
	Announcer   string   `json:"announcer"`
	Service     string   `json:"service"`
	ID          string   `json:"id"`
	CreatedAt   uint64   `json:"created_at"`
	Groups      []string `json:"groups"`
	ReceiptKeys []string `json:"receipt_keys"`
}

// AnnouncedFromJSON converts announced versions.
func AnnouncedFromJSON(js []AnnouncedJSON) []snp07.AnnouncedVersion {
	out := []snp07.AnnouncedVersion{}
	for _, j := range js {
		v := snp07.AnnouncedVersion{Service: j.Service, ID: j.ID, CreatedAt: j.CreatedAt, Groups: j.Groups}
		copy(v.Announcer[:], MustHex(j.Announcer))
		for _, k := range j.ReceiptKeys {
			var rk [32]byte
			copy(rk[:], MustHex(k))
			v.ReceiptKeys = append(v.ReceiptKeys, rk)
		}
		out = append(out, v)
	}
	return out
}

// U64 is a uint64 written as a decimal string, for the sections whose integers may pass 2^53 (order_fit,
// credits): JSON numbers above 2^53 do not survive a JavaScript reader.
type U64 uint64

// MarshalJSON writes the decimal string.
func (u U64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(u), 10) + `"`), nil
}

// UnmarshalJSON reads a decimal string: digits, no sign, no leading zero.
func (u *U64) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return fmt.Errorf("snp07test: %q is not a canonical decimal", s)
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return err
	}
	*u = U64(v)
	return nil
}
