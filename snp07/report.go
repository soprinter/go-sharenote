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
	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/snp08"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protojson"
)

// KindBlockReport is the kind of a block report (SNP-07 §Block report).
const KindBlockReport = 1736

// MaxReportContent bounds a block report's content, in bytes, checked before it is parsed.
const MaxReportContent = 1 << 20

// The claims of a block report.
const (
	ClaimWithheld = "withheld"
	ClaimLate     = "late"
)

// ErrReport is wrapped by every reason a block report is not valid.
var ErrReport = errors.New("snp07: block report not valid")

// ErrReportClaim is wrapped (with ErrReport) when the receipt does not back a claim: a refused chain, a withheld
// claim on a chain the receipt never said was delivered or accepted, a late claim on a block that was not on the
// NSP's tip when the request arrived.
var ErrReportClaim = fmt.Errorf("%w: the receipt does not back the claim", ErrReport)

// ReportClaim is one chain a block report accuses: its block and the claim.
type ReportClaim struct {
	Chain types.ChainID
	Block [32]byte // raw byte order
	Claim string
}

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
// withheld|late}); content the BlockReport with the submitted parent header and each aux chain's header and AuxPoW
// proof (Job.AuxPoW). The miner signs it (ev.Sign) — with the submitter key for the report to name the miner.
func NewBlockReport(receipt *snp07v1.SubmitReceipt, parent *snp07v1.ChainHeader, aux []*snp07v1.ChainHeader, claims map[types.ChainID]string, createdAt time.Time) (*nip01.Event, error) {
	if len(claims) == 0 {
		return nil, fmt.Errorf("%w: no claim", ErrReport)
	}
	content, err := protoContent(&snp07v1.BlockReport{Receipt: receipt, Parent: parent, Aux: aux})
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
		if !in[c] || (claims[c] != ClaimWithheld && claims[c] != ClaimLate) {
			return nil, fmt.Errorf("%w: claim %q on %s", ErrReport, claims[c], c)
		}
		tags = append(tags, []string{"claim", string(c), claims[c]})
	}
	return &nip01.Event{Kind: KindBlockReport, CreatedAt: uint64(createdAt.Unix()), Tags: tags, Content: content}, nil
}

// VerifiedReport is a valid block report: its claims, the digest of its receipt (ReceiptDigest), the receipt's
// announcer, and the event's author — the miner only when AuthorIsSubmitter (pubkey = the receipt's submitter).
type VerifiedReport struct {
	Claims            []ReportClaim // sorted by chain
	ReceiptDigest     [32]byte
	Announcer         [32]byte
	Author            string
	AuthorIsSubmitter bool
}

// refusalReason reports whether a ChainResult reason is a refusal of the submission itself: the NSP's check found
// the block not submittable, so the receipt backs no claim on that chain.
func refusalReason(r string) bool {
	return r == CodeBlockMalformed || r == CodeCoinbaseMismatch || r == ReasonAuxRootMismatch
}

// backs reports whether the receipt's answer for one chain backs a claim: never a refused chain; withheld only on a
// chain answered delivered or STATE_ACCEPTED; late only on a block at the NSP's tip + 1 when the request arrived.
func backs(c *snp07v1.ChainResult, claim string) bool {
	if refusalReason(c.GetReason()) {
		return false
	}
	switch claim {
	case ClaimWithheld:
		return c.GetDelivered() || c.GetState() == snp07v1.State_STATE_ACCEPTED
	case ClaimLate:
		return c.GetHeight() == c.GetTipHeight()+1 && c.GetTipHeight() < c.GetHeight()
	}
	return false
}

// VerifyBlockReport checks a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and
// the receipt key before any signature, the signatures before any proof-of-work hash (P3R1-LAT-09):
//
//   - a kind:1736 with content of at most 1 MiB, exactly one p (the receipt's announcer), x tags listing exactly the
//     receipt's chains, and one or more claims, at most one per chain, each on a chain of the receipt;
//   - the receipt valid (VerifyReceipt) and backing each claim (a refused chain backs none; withheld needs delivered
//     or STATE_ACCEPTED; late needs the block at tip_height + 1);
//   - the event signed;
//   - each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
//     work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
//     header is the report's parent, linking the aux block to it (snp08.AuxPoW.Link), the parent's work meeting the
//     aux header's bits.
//
// Readers count reports by distinct (receipt digest, chain, block) — ReportCounter — never by event: anyone can
// re-sign a published report.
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
	xs := map[string]string{}
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "p":
			if len(t) < 2 {
				return out, fmt.Errorf("%w: p tag", ErrReport)
			}
			p = append(p, t[1])
		case "claim":
			if len(t) < 3 || (t[2] != ClaimWithheld && t[2] != ClaimLate) {
				return out, fmt.Errorf("%w: claim tag", ErrReport)
			}
			if _, dup := claims[t[1]]; dup {
				return out, fmt.Errorf("%w: two claims on %s", ErrReport, t[1])
			}
			claims[t[1]] = t[2]
		case "x":
			if len(t) < 3 {
				return out, fmt.Errorf("%w: x tag", ErrReport)
			}
			if _, dup := xs[t[1]]; dup {
				return out, fmt.Errorf("%w: x tag twice for %s", ErrReport, t[1])
			}
			xs[t[1]] = t[2]
		}
	}
	if len(p) != 1 || len(claims) == 0 {
		return out, fmt.Errorf("%w: exactly one p and at least one claim", ErrReport)
	}
	var rep snp07v1.BlockReport
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(ev.Content), &rep); err != nil {
		return out, fmt.Errorf("%w: content: %v", ErrReport, err)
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
	for chain, claim := range claims {
		c, ok := results[chain]
		if !ok {
			return out, fmt.Errorf("%w: a claim on %s, not a chain of the receipt", ErrReport, chain)
		}
		if !backs(c, claim) {
			return out, fmt.Errorf("%w: %s %s", ErrReportClaim, claim, chain)
		}
	}
	// The receipt: its key listed, then its signature; then the event's.
	if err := VerifyReceipt(r, versions); err != nil {
		return out, fmt.Errorf("%w: %w", ErrReport, err)
	}
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil {
		return out, fmt.Errorf("%w: %v", ErrReport, err)
	}
	// The headers and the proofs of work.
	parentChain := types.ChainID(rep.GetParent().GetChain())
	pc, ok := reg.Lookup(parentChain)
	if !ok || len(rep.GetParent().GetHeader()) != snp02.HeaderSize {
		return out, fmt.Errorf("%w: parent header", ErrReport)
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
	for chain, claim := range claims {
		var raw [32]byte
		copy(raw[:], results[chain].GetBlock())
		out.Claims = append(out.Claims, ReportClaim{Chain: types.ChainID(chain), Block: raw, Claim: claim})
	}
	slices.SortFunc(out.Claims, func(x, y ReportClaim) int { return bytes.Compare([]byte(x.Chain), []byte(y.Chain)) })
	return out, nil
}

// reportKey is what readers count a report by: (receipt digest, chain, block).
type reportKey struct {
	digest [32]byte
	chain  types.ChainID
	block  [32]byte
}

// ReportCounter counts valid block reports against NSPs by distinct (receipt digest, chain, block), never by event
// (SNP-07 §Block report): the same receipt re-published under other keys counts once.
type ReportCounter struct {
	seen map[reportKey]struct{}
	by   map[[32]byte]int
}

// Add counts r's claims not counted before and returns how many were new.
func (c *ReportCounter) Add(r VerifiedReport) int {
	if c.seen == nil {
		c.seen, c.by = map[reportKey]struct{}{}, map[[32]byte]int{}
	}
	n := 0
	for _, cl := range r.Claims {
		k := reportKey{r.ReceiptDigest, cl.Chain, cl.Block}
		if _, ok := c.seen[k]; ok {
			continue
		}
		c.seen[k] = struct{}{}
		c.by[r.Announcer]++
		n++
	}
	return n
}

// Against is the number of distinct accused blocks counted against announcer.
func (c *ReportCounter) Against(announcer [32]byte) int { return c.by[announcer] }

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
