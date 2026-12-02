package snp07

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/snp08"
	"github.com/soprinter/go-sharenote/v2/types"
	"google.golang.org/protobuf/encoding/protojson"
)

// KindBlockReport is the kind of a block report (SNP-07 §Block report).
const KindBlockReport = 1736

// MaxReportContent bounds a block report's content, in bytes, checked before it is parsed.
const MaxReportContent = 1 << 20

// The claims of a block report.
const (
	ClaimWithheld     = "withheld"
	ClaimLate         = "late"
	ClaimFalseRefusal = "false-refusal"
)

func knownClaim(c string) bool { return c == ClaimWithheld || c == ClaimLate || c == ClaimFalseRefusal }

// ErrReport is wrapped by every reason a block report is not valid.
var ErrReport = errors.New("snp07: block report not valid")

// ErrReportClaim is wrapped (with ErrReport) when the receipt does not back a claim: withheld or late on an answer
// other than pending or accepted with no reason at the NSP's tip + 1 (P3F6-3: late is backed exactly like withheld),
// a false-refusal claim on a chain not refused or whose refusal the report's evidence — the template and submission
// bytes the receipt binds — does not disprove.
var ErrReportClaim = fmt.Errorf("%w: the receipt does not back the claim", ErrReport)

// ErrClaimVersion is wrapped (with ErrReport) when every claim of a report is of a newer version — a claim value
// this reader does not know (P3F3-9): the report is unknown-version, neither valid nor counted.
var ErrClaimVersion = fmt.Errorf("%w: every claim is of a newer version (unknown-version)", ErrReport)

// LaterReceiptGap is how much later, in ms, a report's later_receipt must have been received than its receipt
// (SNP-07 §Block report, P3F5-3): the resubmit rule's 5 s, after which the server that held the block (the same
// receipt_pubkey, P3F7-7) has delivered it.
const LaterReceiptGap = 5000

// ReportClaim is one chain a block report accuses: its block, the claim, the receipt's answer for that chain
// (P3F4-3), which a reader shows beside the claim, and whether the report's later_receipt — the same submission,
// received at least 5 s later — answers the chain pending, not delivered, with no reason (P3F5-3). Standing judges it.
type ReportClaim struct {
	Chain     types.ChainID
	Block     [32]byte // raw byte order
	Claim     string
	State     snp07v1.State // the receipt's answer for the chain
	Delivered bool
	StillHeld bool // the later receipt answers the chain pending, not delivered, no reason
}

// Landed is a reader's own main-chain view of a block (SNP-07 §Block report, Counting; P3F5-3).
type Landed int

// The answers of a ChainView.
const (
	LandedUnknown Landed = iota // the reader cannot tell yet (its node lags, the height not yet two blocks deep)
	LandedNo                    // another block holds its height in the reader's main chain
	LandedYes                   // the block is in the reader's main chain
)

// ChainView answers, from the reader's own nodes or headers, whether a chain's block landed in its main chain. A nil
// ChainView answers LandedUnknown for every block.
type ChainView func(chain types.ChainID, block [32]byte) Landed

func (v ChainView) landed(chain types.ChainID, block [32]byte) Landed {
	if v == nil {
		return LandedUnknown
	}
	return v(chain, block)
}

// Standing is what a valid known claim is to a reader (SNP-07 §Block report, Counting): only an accusation counts;
// every other standing is shown beside the report, never counted.
type Standing string

// The standings of a claim (SNP-07 §Block report, Counting). Each shows one text (ReportClaim.Text).
const (
	// StandingAccusation counts: a false-refusal; or a withheld or late claim over a pending, not-delivered answer
	// that a later receipt of the same server shows still undelivered 5 s on, whose block the reader sees out of its
	// main chain.
	StandingAccusation Standing = "accusation"
	// StandingHandedOn: withheld or late over an accepted answer or a pending one the NSP said it delivered — the
	// receipt shows the block handed on to the node, and an honest NSP's block lost in a race reads the same (P3F5-2,
	// P3F7-9). It says nothing of whether the block landed: the reader's view may not know yet.
	StandingHandedOn Standing = "handed-on"
	// StandingUnconfirmed: over a pending, not-delivered answer with no later receipt still pending 5 s on — an
	// honest NSP whose node took over 2 s answers the same (P3F5-3).
	StandingUnconfirmed Standing = "unconfirmed"
	// StandingUnverified: the evidence holds, but the reader's view cannot yet tell whether the block landed.
	StandingUnverified Standing = "unverified"
	// StandingLanded: the reader's main chain holds the block.
	StandingLanded Standing = "landed"
)

// The display texts of the standings: SNP-07 §Block report's one standing-text table (P3F6-3), the reference English
// wording of each standing — the vectors carry them. The standing is what readers must agree on; a reader may show a
// faithful translation of its text (P3R7-EXT-04). Each states only what the receipt proves (P3F7-9).
const (
	TextFalseRefusal  = "refused a valid block"                           // accusation, false-refusal
	TextWithheld      = "received it and never sent it"                   // accusation, withheld
	TextLate          = "sent it too late"                                // accusation, late
	TextLanded        = "the block is in the main chain"                  // landed
	TextAccepted      = "its node accepted the block"                     // handed-on over an accepted answer
	TextSaidDelivered = "said it delivered the block"                     // handed-on over a pending answer said delivered
	TextUnconfirmed   = "pending once, not confirmed by a second receipt" // unconfirmed
	TextUnverified    = "not yet seen out of the main chain"              // unverified
)

// Standing judges a valid known claim under the reader's main-chain view (SNP-07 §Block report, Counting; P3F5-2,
// P3F5-3). A false-refusal is an accusation: its evidence is the re-run, not the chain. A withheld or late claim is,
// in this order: landed when the view holds the block; handed-on unless the receipt answered pending and not
// delivered; unconfirmed unless the later receipt still answers so; unverified while the view cannot tell; else an
// accusation.
func (c ReportClaim) Standing(view ChainView) Standing {
	if c.Claim == ClaimFalseRefusal {
		return StandingAccusation
	}
	landed := view.landed(c.Chain, c.Block)
	switch {
	case landed == LandedYes:
		return StandingLanded
	case c.State != snp07v1.State_STATE_PENDING || c.Delivered:
		return StandingHandedOn
	case !c.StillHeld:
		return StandingUnconfirmed
	case landed == LandedUnknown:
		return StandingUnverified
	}
	return StandingAccusation
}

// Text is the claim's one display text under view: the row of SNP-07's standing-text table for its standing — by
// the claim for an accusation, by the answer for handed-on (P3F6-3).
func (c ReportClaim) Text(view ChainView) string { return standingText(c, c.Standing(view)) }

func standingText(c ReportClaim, st Standing) string {
	switch st {
	case StandingAccusation:
		switch c.Claim {
		case ClaimFalseRefusal:
			return TextFalseRefusal
		case ClaimLate:
			return TextLate
		}
		return TextWithheld
	case StandingLanded:
		return TextLanded
	case StandingHandedOn:
		if c.State == snp07v1.State_STATE_ACCEPTED {
			return TextAccepted
		}
		return TextSaidDelivered
	case StandingUnconfirmed:
		return TextUnconfirmed
	default:
		return TextUnverified
	}
}

// standingRank orders the standings of one block: Judge keeps the strongest (SNP-07 §Block report, Counting).
var standingRank = map[Standing]int{StandingLanded: 1, StandingHandedOn: 2, StandingUnconfirmed: 3, StandingUnverified: 4,
	StandingAccusation: 5}

// protoContent returns the protojson of m with the proto field names, compacted: one spelling, whatever whitespace
// the encoder chose.
func protoContent(m *snp07v1.BlockReport) (string, error) {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// NewBlockReport returns the unsigned kind:1736 block report for a receipt: tags p = the receipt's announcer, one x
// per chain of the receipt (its block hash in display order) and one claim per accused chain ({"claim", chain,
// withheld|late|false-refusal}); content the BlockReport with the submitted parent header and each aux chain's header
// and AuxPoW proof (Job.AuxPoW). The miner signs it (ev.Sign) — with the submitter key for the report to name the
// miner. A false-refusal claim also needs the template the submission was checked against and the submission bytes
// as sent: NewBlockReportOf.
func NewBlockReport(receipt *snp07v1.SubmitReceipt, parent *snp07v1.ChainHeader, aux []*snp07v1.ChainHeader, claims map[types.ChainID]string, createdAt time.Time) (*nip01.Event, error) {
	return NewBlockReportOf(&snp07v1.BlockReport{Receipt: receipt, Parent: parent, Aux: aux}, claims, createdAt)
}

// NewBlockReportOf is NewBlockReport over a whole BlockReport content: with template (CheckedTemplateOf) and the
// submission bytes the client sent (the bytes the receipt's submission_digest hashes) set for a false-refusal claim,
// and later_receipt — the receipt of the same submission resubmitted at least 5 s after receipt — for a withheld or
// late claim to count (P3F5-3).
func NewBlockReportOf(rep *snp07v1.BlockReport, claims map[types.ChainID]string, createdAt time.Time) (*nip01.Event, error) {
	if len(claims) == 0 {
		return nil, fmt.Errorf("%w: no claim", ErrReport)
	}
	receipt := rep.GetReceipt()
	content, err := protoContent(rep)
	if err != nil {
		return nil, err
	}
	b := receipt.GetBody()
	tags := [][]string{{"p", hex.EncodeToString(b.GetAnnouncer())}}
	in := map[types.ChainID]bool{}
	for _, c := range b.GetChains() {
		if len(c.GetBlock()) != 32 {
			return nil, fmt.Errorf("%w: a receipt block hash is not 32 bytes", ErrReport)
		}
		var raw [32]byte
		copy(raw[:], c.GetBlock())
		tags = append(tags, []string{"x", c.GetChain(), DisplayHex(raw)})
		in[types.ChainID(c.GetChain())] = true
	}
	chains := make([]types.ChainID, 0, len(claims))
	for c := range claims {
		chains = append(chains, c)
	}
	slices.Sort(chains)
	for _, c := range chains {
		if !in[c] || !knownClaim(claims[c]) {
			return nil, fmt.Errorf("%w: claim %q on %s", ErrReport, claims[c], c)
		}
		tags = append(tags, []string{"claim", string(c), claims[c]})
	}
	return &nip01.Event{Kind: KindBlockReport, CreatedAt: uint64(createdAt.Unix()), Tags: tags, Content: content}, nil
}

// VerifiedReport is a valid block report: its claims, each with the receipt's answer for its chain (shown beside
// it; ReportClaim.Counts), the claims of a newer version it carries beside them (shown as unknown, never counted,
// their backing not judged), the digest of its receipt (ReceiptDigest, which evidence a
// reader shows), the receipt's announcer, and the event's author — the miner only when AuthorIsSubmitter (pubkey =
// the receipt's submitter).
type VerifiedReport struct {
	Claims            []ReportClaim // sorted by chain
	Unknown           []ReportClaim // sorted by chain; Claim is the value as written
	ReceiptDigest     [32]byte
	Announcer         [32]byte
	Author            string
	AuthorIsSubmitter bool
}

// WillCount is Judge on the single report a client is about to publish (SNP-07 §Block report, Publish report;
// P3F6-3): the report verified as every reader verifies it (VerifyBlockReport — an invalid report is its error, never
// "will count"), then each claim's standing and text under the client's own view (nil: unknown). A client SHOULD tell
// the miner the standing and text of each claim that is not an accusation (unverified: one once the block is two deep
// out of the main chain) — it is shown, never counted — and SHOULD NOT offer it as an accusation. The client signs
// the report first (any key; the submitter's names the miner): judging it costs nothing to publish.
func WillCount(ev *nip01.Event, versions []AnnouncedVersion, reg *types.Registry, view ChainView) (Judgement, error) {
	r, err := VerifyBlockReport(ev, versions, reg)
	if err != nil {
		return nil, err
	}
	return Judge([]VerifiedReport{r}, view), nil
}

// Backs reports whether the receipt's answer for one chain backs a claim: withheld and late alike (P3F6-3) only on a
// chain answered pending (delivered or not) or accepted, with no reason, at the NSP's tip + 1 (P3F3-2) — a stale,
// rejected, orphaned or matured answer, a reason, or a block already behind the NSP's tip shows the block lost or too
// late on its own; false-refusal only on a refused chain, whose disproof the caller checks after the signatures
// (RefusalDisproved). Exported for a client judging its own kept receipts before it builds a report
// (GO-SHARENOTE-0026), so it never mirrors the rule.
func Backs(c *snp07v1.ChainResult, claim string) bool {
	onTip := c.GetTipHeight() < c.GetHeight() && c.GetHeight() == c.GetTipHeight()+1
	switch claim {
	case ClaimWithheld, ClaimLate:
		st := c.GetState()
		return (st == snp07v1.State_STATE_PENDING || st == snp07v1.State_STATE_ACCEPTED) && c.GetReason() == "" && onTip
	case ClaimFalseRefusal:
		return RefusalReason(c.GetReason())
	}
	return false
}

// VerifyBlockReport checks a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and
// the receipt key before any signature, the signatures before any proof-of-work hash (P3R1-LAT-09):
//
//   - a kind:1736 with content of at most 1 MiB and a submission of at most MaxSubmission bytes, exactly one p of two
//     elements (the receipt's announcer), x tags of three elements listing exactly the receipt's chains, and one or
//     more claims of exactly three elements,
//     at most one per chain, each on a chain of the receipt; a claim value this reader does not know is of a newer
//     version (P3F3-9): not counted, its backing not judged, listed in VerifiedReport.Unknown — and a report with no
//     known claim is ErrClaimVersion (unknown-version);
//   - the receipt's answer backing each known claim (Backs); later_receipt, if set, the same server's receipt of the
//     same submission received at least LaterReceiptGap later (LaterOf); the receipt and later_receipt valid
//     (VerifyReceipt);
//   - the event signed;
//   - each false-refusal disproved (RefusalDisproved: the submission and template the receipt binds, the NSP's check
//     re-run on them — hashes, so after the signatures);
//   - each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
//     work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
//     header is the report's parent, linking the aux block to it (snp08.AuxPoW.Link), the parent's work meeting the
//     aux header's bits.
//
// Readers count reports by distinct (announcer, chain, block) — Judge — never by event or receipt: anyone can re-sign
// a published report, and one block resubmitted earns many receipts. A valid claim is not an accusation by itself:
// ReportClaim.Standing judges it under the reader's chain view (P3F5-2, P3F5-3).
func VerifyBlockReport(ev *nip01.Event, versions []AnnouncedVersion, reg *types.Registry) (VerifiedReport, error) {
	var out VerifiedReport
	if ev.Kind != KindBlockReport {
		return out, fmt.Errorf("%w: kind %d", ErrReport, ev.Kind)
	}
	if len(ev.Content) > MaxReportContent {
		return out, fmt.Errorf("%w: content past 1 MiB", ErrReport)
	}
	var p []string
	claims := map[string]string{}
	unknown := map[string]string{}
	xs := map[string]string{}
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "p":
			if len(t) != 2 { // exactly two, as claim is exactly three (P3F5, EXT-03)
				return out, fmt.Errorf("%w: p tag", ErrReport)
			}
			p = append(p, t[1])
		case "claim":
			if len(t) != 3 { // exactly three: a new meaning comes as a new claim value, never an element (P3F4-9)
				return out, fmt.Errorf("%w: claim tag", ErrReport)
			}
			_, dup := claims[t[1]]
			if _, dupUnknown := unknown[t[1]]; dup || dupUnknown {
				return out, fmt.Errorf("%w: two claims on %s", ErrReport, t[1])
			}
			if knownClaim(t[2]) {
				claims[t[1]] = t[2]
			} else {
				unknown[t[1]] = t[2]
			}
		case "x":
			if len(t) != 3 {
				return out, fmt.Errorf("%w: x tag", ErrReport)
			}
			if _, dup := xs[t[1]]; dup {
				return out, fmt.Errorf("%w: x tag twice for %s", ErrReport, t[1])
			}
			xs[t[1]] = t[2]
		}
	}
	if len(p) != 1 || len(claims)+len(unknown) == 0 {
		return out, fmt.Errorf("%w: exactly one p and at least one claim", ErrReport)
	}
	if len(claims) == 0 {
		return out, ErrClaimVersion
	}
	rep, err := DecodeReportContent(ev.Content)
	if err != nil {
		return out, err
	}
	if len(rep.GetSubmission()) > MaxSubmission {
		return out, fmt.Errorf("%w: submission past %d bytes", ErrReport, MaxSubmission)
	}
	if tp := rep.GetTemplate(); tp != nil && tp.GetChain() != rep.GetParent().GetChain() {
		// The re-run's algorithm comes from the parent chain: it must be the template's, which the receipt binds.
		return out, fmt.Errorf("%w: parent.chain is not the template's chain", ErrReport)
	}
	r := rep.GetReceipt()
	b := r.GetBody()
	if p[0] != hex.EncodeToString(b.GetAnnouncer()) {
		return out, fmt.Errorf("%w: p is not the receipt's announcer", ErrReport)
	}
	if len(xs) != len(b.GetChains()) {
		return out, fmt.Errorf("%w: x tags do not list exactly the receipt's chains", ErrReport)
	}
	results := map[string]*snp07v1.ChainResult{}
	for _, c := range b.GetChains() {
		if len(c.GetBlock()) != 32 {
			return out, fmt.Errorf("%w: receipt block hash", ErrReport)
		}
		var raw [32]byte
		copy(raw[:], c.GetBlock())
		if xs[c.GetChain()] != DisplayHex(raw) {
			return out, fmt.Errorf("%w: x tag of %s", ErrReport, c.GetChain())
		}
		results[c.GetChain()] = c
	}
	// Every claim's chain first, then each known claim's backing: one verdict whatever the map order.
	for _, set := range []map[string]string{claims, unknown} {
		for chain := range set {
			if _, ok := results[chain]; !ok {
				return out, fmt.Errorf("%w: a claim on %s, not a chain of the receipt", ErrReport, chain)
			}
		}
	}
	for chain, claim := range claims {
		if !Backs(results[chain], claim) {
			return out, fmt.Errorf("%w: %s %s", ErrReportClaim, claim, chain)
		}
	}
	later := rep.GetLaterReceipt()
	if later != nil && !LaterOf(b, later.GetBody()) {
		return out, fmt.Errorf("%w: later_receipt is not the same server's receipt of the submission at least 5 s later", ErrReport)
	}
	// The receipts: each key listed, then each signature; then the event's.
	if err := VerifyReceipt(r, versions); err != nil {
		return out, fmt.Errorf("%w: %w", ErrReport, err)
	}
	if later != nil {
		if err := VerifyReceipt(later, versions); err != nil {
			return out, fmt.Errorf("%w: later_receipt: %w", ErrReport, err)
		}
	}
	// SNP-01's signed-event check (P3F11-2): id, pubkey and sig in lowercase hex, so a re-cased copy is no report.
	if err := evt.CheckSigned(ev); err != nil {
		return out, fmt.Errorf("%w: %v", ErrReport, err)
	}
	// The headers and the proofs of work.
	parentChain := types.ChainID(rep.GetParent().GetChain())
	pc, ok := reg.Lookup(parentChain)
	if !ok || len(rep.GetParent().GetHeader()) != snp02.HeaderSize {
		return out, fmt.Errorf("%w: parent header", ErrReport)
	}
	// The false refusals: the NSP's check re-run on the bytes the receipt binds (hashes, after the signatures), once
	// per report.
	var rerun []ChainBlock
	ran, rerunOK := false, false
	for chain, claim := range claims {
		if claim != ClaimFalseRefusal {
			continue
		}
		if !ran {
			rerun, rerunOK = Rerun(rep, reg, pc.Algorithm+"-aux")
			ran = true
		}
		if !rerunOK || !Disproves(rerun, results[chain]) {
			return out, fmt.Errorf("%w: %s %s", ErrReportClaim, claim, chain)
		}
	}
	var parent snp02.Header
	copy(parent[:], rep.GetParent().GetHeader())
	aux := map[string]*snp07v1.ChainHeader{}
	for _, a := range rep.GetAux() {
		if _, dup := aux[a.GetChain()]; dup || a.GetChain() == string(parentChain) {
			return out, fmt.Errorf("%w: aux header twice for %s", ErrReport, a.GetChain())
		}
		aux[a.GetChain()] = a
	}
	var work [32]byte
	worked := false
	parentWork := func() ([32]byte, error) {
		if !worked {
			h, err := snp02.ParentHash(pc.Algorithm+"-aux", &parent)
			if err != nil {
				return h, err
			}
			work, worked = h, true
		}
		return work, nil
	}
	for _, c := range b.GetChains() {
		var raw [32]byte
		copy(raw[:], c.GetBlock())
		cc, ok := reg.Lookup(types.ChainID(c.GetChain()))
		if !ok {
			return out, fmt.Errorf("%w: chain %s not in the registry", ErrReport, c.GetChain())
		}
		header := parent[:]
		if c.GetChain() != string(parentChain) {
			a, ok := aux[c.GetChain()]
			if !ok {
				return out, fmt.Errorf("%w: no header for %s", ErrReport, c.GetChain())
			}
			delete(aux, c.GetChain())
			header = a.GetHeader()
			proof, err := snp08.ParseAuxPoW(a.GetAuxpow())
			if err != nil {
				return out, fmt.Errorf("%w: %s's AuxPoW: %w", ErrReport, c.GetChain(), err)
			}
			if proof.Parent != parent {
				return out, fmt.Errorf("%w: %s's AuxPoW is over another parent header", ErrReport, c.GetChain())
			}
			if err := proof.Link(raw, &cc); err != nil {
				return out, fmt.Errorf("%w: %s: %w", ErrReport, c.GetChain(), err)
			}
		}
		id, err := cc.BlockHash(header)
		if err != nil || id != raw {
			return out, fmt.Errorf("%w: header of %s does not hash to its block", ErrReport, c.GetChain())
		}
		h, err := parentWork()
		if err != nil {
			return out, fmt.Errorf("%w: %v", ErrReport, err)
		}
		var hdr snp02.Header
		copy(hdr[:], header)
		if !snp02.IsBlock(h, hdr.Bits()) {
			return out, fmt.Errorf("%w: the parent proof of work does not meet %s's bits", ErrReport, c.GetChain())
		}
	}
	if len(aux) != 0 {
		return out, fmt.Errorf("%w: an aux header for a chain not in the receipt", ErrReport)
	}
	d, _ := ReceiptDigest(b)
	out.ReceiptDigest = d
	copy(out.Announcer[:], b.GetAnnouncer())
	out.Author = ev.PubKey
	out.AuthorIsSubmitter = ev.PubKey == hex.EncodeToString(b.GetSubmitter())
	stillHeld := map[string]bool{}
	for _, c := range later.GetBody().GetChains() {
		if r, ok := results[c.GetChain()]; ok && bytes.Equal(c.GetBlock(), r.GetBlock()) {
			stillHeld[c.GetChain()] = StillHeld(c)
		}
	}
	claimOf := func(chain, claim string) ReportClaim {
		c := results[chain]
		rc := ReportClaim{Chain: types.ChainID(chain), Claim: claim, State: c.GetState(), Delivered: c.GetDelivered(),
			StillHeld: stillHeld[chain]}
		copy(rc.Block[:], c.GetBlock())
		return rc
	}
	for chain, claim := range claims {
		out.Claims = append(out.Claims, claimOf(chain, claim))
	}
	for chain, claim := range unknown {
		out.Unknown = append(out.Unknown, claimOf(chain, claim))
	}
	byChain := func(x, y ReportClaim) int { return bytes.Compare([]byte(x.Chain), []byte(y.Chain)) }
	slices.SortFunc(out.Claims, byChain)
	slices.SortFunc(out.Unknown, byChain)
	return out, nil
}

// JudgedBlock is one distinct reported block — (announcer, chain, block), what readers count by — with the strongest
// standing any valid known claim on it has under the reader's view, the claim giving it (the evidence shown: among
// claims of that standing the lowest receipt digest, then the lowest claim value) and that claim's text.
type JudgedBlock struct {
	Announcer     [32]byte
	Claim         ReportClaim
	ReceiptDigest [32]byte
	Standing      Standing
	Text          string
}

// Judgement is what a reader shows of a set of valid block reports under one chain view: one JudgedBlock per distinct
// (announcer, chain, block), sorted by announcer, chain and block.
type Judgement []JudgedBlock

// Judge judges valid block reports under the reader's main-chain view (SNP-07 §Block report, Counting; P3F6-3): a
// pure function of the reports and the view, so the order the reports were met never matters, and a reader whose view
// changes — a block two deep, a reorg landing an accused block — calls it again with the new view: an accusation is
// taken back as the view says landed, an unverified block becomes landed or an accusation. Counted by distinct
// (announcer, chain, block), never by event or receipt (P3F2-4): the same receipt re-published under other keys, and
// the many receipts one block earns by resubmission, give one block. Only accusations count (Judgement.Against); the
// others are tallied apart (Judgement.Count) and shown, never counted (P3F4-3, P3F5-2, P3F5-3). Claims of a newer
// version (VerifiedReport.Unknown) are not judged.
func Judge(reports []VerifiedReport, view ChainView) Judgement {
	type key struct {
		announcer [32]byte
		chain     types.ChainID
		block     [32]byte
	}
	best := map[key]JudgedBlock{}
	for _, r := range reports {
		for _, cl := range r.Claims {
			k := key{r.Announcer, cl.Chain, cl.Block}
			st := cl.Standing(view)
			j := JudgedBlock{Announcer: r.Announcer, Claim: cl, ReceiptDigest: r.ReceiptDigest, Standing: st, Text: standingText(cl, st)}
			if was, ok := best[k]; ok && !stronger(j, was) {
				continue
			}
			best[k] = j
		}
	}
	out := make(Judgement, 0, len(best))
	for _, j := range best {
		out = append(out, j)
	}
	slices.SortFunc(out, func(x, y JudgedBlock) int {
		if c := bytes.Compare(x.Announcer[:], y.Announcer[:]); c != 0 {
			return c
		}
		if c := bytes.Compare([]byte(x.Claim.Chain), []byte(y.Claim.Chain)); c != 0 {
			return c
		}
		return bytes.Compare(x.Claim.Block[:], y.Claim.Block[:])
	})
	return out
}

// stronger reports whether j is the evidence shown over was for one block: the stronger standing, then the lower
// receipt digest, then the lower claim value — one answer whatever the order.
func stronger(j, was JudgedBlock) bool {
	if a, b := standingRank[j.Standing], standingRank[was.Standing]; a != b {
		return a > b
	}
	if c := bytes.Compare(j.ReceiptDigest[:], was.ReceiptDigest[:]); c != 0 {
		return c < 0
	}
	if j.Claim.Claim != was.Claim.Claim {
		return j.Claim.Claim < was.Claim.Claim
	}
	// One receipt answers a chain one way; only its later receipt differs between reports, which changes neither the
	// standing nor the text here: kept total, so the judgement is one value whatever the order.
	if j.Claim.State != was.Claim.State {
		return j.Claim.State < was.Claim.State
	}
	if j.Claim.Delivered != was.Claim.Delivered {
		return !j.Claim.Delivered
	}
	return j.Claim.StillHeld && !was.Claim.StillHeld
}

// Against is the number of distinct accused blocks counted against announcer.
func (j Judgement) Against(announcer [32]byte) int { return j.Count(announcer, StandingAccusation) }

// Count is the number of distinct blocks reported against announcer whose strongest standing is st.
func (j Judgement) Count(announcer [32]byte, st Standing) int {
	n := 0
	for _, b := range j {
		if b.Announcer == announcer && b.Standing == st {
			n++
		}
	}
	return n
}

// AuxPoW returns the AuxPoW proof of aux chain chain for a block found on job j — the coinbase sent and the parent
// header — in the merge scheme's encoding (snp08.AuxPoW, SNP-08 §Found blocks): what a block report carries for
// each aux chain of its receipt.
func (j *Job) AuxPoW(reg *types.Registry, chain types.ChainID, coinbase []byte, header snp02.Header) ([]byte, error) {
	t := j.Template
	a, ok := t.AuxOf(chain)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrAuxChain, chain)
	}
	h := t.Tree.AuxBranch.Len()
	if h > MaxAuxTreeHeight || t.Tree.Slot >= 1<<uint(h) {
		return nil, ErrTreeSize
	}
	leaves := make([][32]byte, 1<<uint(h))
	for i := range t.Aux {
		c, ok := reg.Lookup(t.Aux[i].Chain)
		if !ok || t.Aux[i].Slot >= uint32(len(leaves)) {
			return nil, fmt.Errorf("%w: %s", ErrAuxChain, t.Aux[i].Chain)
		}
		id, err := c.BlockHash(t.Aux[i].Header[:])
		if err != nil {
			return nil, err
		}
		leaves[t.Aux[i].Slot] = id
	}
	leaves[t.Tree.Slot] = j.ZChainHash
	p := snp08.AuxPoW{Coinbase: coinbase, CoinbaseBranch: t.CoinbaseBranch, AuxBranch: siblings(leaves, a.Slot),
		AuxIndex: a.Slot, Parent: header}
	pow.Sha256d(&p.ParentHash, header[:])
	return p.MarshalBinary()
}

// ReceiptDigestOf is the digest readers count reports by: SHA-256 of the receipt's canonical encoding (ReceiptDigest).
func ReceiptDigestOf(r *snp07v1.SubmitReceipt) ([32]byte, error) { return ReceiptDigest(r.GetBody()) }

// LaterOf reports whether later is the same server's receipt of the same submission as first, received at least
// LaterReceiptGap later (SNP-07 §Block report, P3F5-3, P3F7-7): the same receipt_pubkey — the key of the endpoint
// called, which a client checks on every receipt (Submitted.ReceiptPubkey), so another endpoint's receipt never
// counts — and the same announcer, group, submitter, template and submission digests. instance_id is opaque and the
// server's to write: it is not matched, so a server writing a new one per answer cannot escape an accusation.
func LaterOf(first, later *snp07v1.ReceiptBody) bool {
	return later != nil && bytes.Equal(first.GetReceiptPubkey(), later.GetReceiptPubkey()) &&
		bytes.Equal(first.GetAnnouncer(), later.GetAnnouncer()) && first.GetGroup() == later.GetGroup() &&
		bytes.Equal(first.GetSubmitter(), later.GetSubmitter()) &&
		bytes.Equal(first.GetTemplateDigest(), later.GetTemplateDigest()) &&
		bytes.Equal(first.GetSubmissionDigest(), later.GetSubmissionDigest()) &&
		later.GetReceivedAt() >= first.GetReceivedAt() && later.GetReceivedAt()-first.GetReceivedAt() >= LaterReceiptGap
}

// StillHeld reports whether a later_receipt's answer for one chain still holds the block: pending, not delivered, no
// reason (ReportClaim.StillHeld, P3F5-3). Exported with Backs and LaterOf (GO-SHARENOTE-0026).
func StillHeld(c *snp07v1.ChainResult) bool {
	return c.GetState() == snp07v1.State_STATE_PENDING && !c.GetDelivered() && c.GetReason() == ""
}
