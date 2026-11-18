package snp07

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protojson"
)

// KindBlockReport is the kind of a block report (SNP-07 §Block report).
const KindBlockReport = 1736

// The claims of a block report.
const (
	ClaimWithheld = "withheld"
	ClaimLate     = "late"
)

// ErrReport is wrapped by every reason a block report is not valid.
var ErrReport = errors.New("snp07: block report not valid")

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
// per chain of the receipt (its block hash in display order) and the claim; content the BlockReport with the
// submitted parent header and each aux chain's header. The miner's identity key signs it (ev.Sign).
func NewBlockReport(receipt *snp07v1.SubmitReceipt, parent *snp07v1.ChainHeader, aux []*snp07v1.ChainHeader, claim string, createdAt time.Time) (*nip01.Event, error) {
	if claim != ClaimWithheld && claim != ClaimLate {
		return nil, fmt.Errorf("%w: claim %q", ErrReport, claim)
	}
	content, err := protoContent(&snp07v1.BlockReport{Receipt: receipt, Parent: parent, Aux: aux})
	if err != nil {
		return nil, err
	}
	b := receipt.GetBody()
	tags := [][]string{{"p", hex.EncodeToString(b.GetAnnouncer())}}
	for _, c := range b.GetChains() {
		if len(c.GetBlock()) != 32 {
			return nil, fmt.Errorf("%w: a receipt block hash is not 32 bytes", ErrReport)
		}
		var raw [32]byte
		copy(raw[:], c.GetBlock())
		tags = append(tags, []string{"x", c.GetChain(), DisplayHex(raw)})
	}
	tags = append(tags, []string{"claim", claim})
	ev := &nip01.Event{Kind: KindBlockReport, CreatedAt: uint64(createdAt.Unix()), Tags: tags, Content: content}
	return ev, nil
}

// VerifyBlockReport checks a block report (SNP-07 §Block report) and returns its claim: the event is a signed
// kind:1736 with exactly one p, one claim (withheld or late) and x tags listing exactly the receipt's chains; its
// receipt is valid (VerifyReceipt against keys) and p is its announcer; each header hashes to its chain's block —
// the parent header when the parent is a chain of the receipt, and one aux header per other chain of the receipt —
// and the parent header's proof of work under the parent chain's merged algorithm meets the bits of each header
// listed. The claim itself a reader checks against the chain's own headers at that height.
func VerifyBlockReport(ev *nip01.Event, keys []AnnouncedKey, reg *types.Registry) (string, error) {
	if ev.Kind != KindBlockReport {
		return "", fmt.Errorf("%w: kind %d", ErrReport, ev.Kind)
	}
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil {
		return "", fmt.Errorf("%w: %v", ErrReport, err)
	}
	var p, claim []string
	xs := map[string]string{}
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "p":
			if len(t) < 2 {
				return "", fmt.Errorf("%w: p tag", ErrReport)
			}
			p = append(p, t[1])
		case "claim":
			if len(t) < 2 {
				return "", fmt.Errorf("%w: claim tag", ErrReport)
			}
			claim = append(claim, t[1])
		case "x":
			if len(t) < 3 {
				return "", fmt.Errorf("%w: x tag", ErrReport)
			}
			if _, dup := xs[t[1]]; dup {
				return "", fmt.Errorf("%w: x tag twice for %s", ErrReport, t[1])
			}
			xs[t[1]] = t[2]
		}
	}
	if len(p) != 1 || len(claim) != 1 || (claim[0] != ClaimWithheld && claim[0] != ClaimLate) {
		return "", fmt.Errorf("%w: exactly one p and one claim (withheld or late)", ErrReport)
	}
	var rep snp07v1.BlockReport
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(ev.Content), &rep); err != nil {
		return "", fmt.Errorf("%w: content: %v", ErrReport, err)
	}
	r := rep.GetReceipt()
	if err := VerifyReceipt(r, keys); err != nil {
		return "", fmt.Errorf("%w: %w", ErrReport, err)
	}
	b := r.GetBody()
	if p[0] != hex.EncodeToString(b.GetAnnouncer()) {
		return "", fmt.Errorf("%w: p is not the receipt's announcer", ErrReport)
	}
	if len(xs) != len(b.GetChains()) {
		return "", fmt.Errorf("%w: x tags do not list exactly the receipt's chains", ErrReport)
	}
	parentChain := types.ChainID(rep.GetParent().GetChain())
	pc, ok := reg.Lookup(parentChain)
	if !ok || len(rep.GetParent().GetHeader()) != snp02.HeaderSize {
		return "", fmt.Errorf("%w: parent header", ErrReport)
	}
	var parent snp02.Header
	copy(parent[:], rep.GetParent().GetHeader())
	h, err := snp02.ParentHash(pc.Algorithm+"-aux", &parent)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrReport, err)
	}
	aux := map[string][]byte{}
	for _, a := range rep.GetAux() {
		if _, dup := aux[a.GetChain()]; dup || a.GetChain() == string(parentChain) {
			return "", fmt.Errorf("%w: aux header twice for %s", ErrReport, a.GetChain())
		}
		aux[a.GetChain()] = a.GetHeader()
	}
	for _, c := range b.GetChains() {
		if len(c.GetBlock()) != 32 {
			return "", fmt.Errorf("%w: receipt block hash", ErrReport)
		}
		var raw [32]byte
		copy(raw[:], c.GetBlock())
		if xs[c.GetChain()] != DisplayHex(raw) {
			return "", fmt.Errorf("%w: x tag of %s", ErrReport, c.GetChain())
		}
		header := parent[:]
		if c.GetChain() != string(parentChain) {
			var ok bool
			if header, ok = aux[c.GetChain()]; !ok {
				return "", fmt.Errorf("%w: no header for %s", ErrReport, c.GetChain())
			}
			delete(aux, c.GetChain())
		}
		cc, ok := reg.Lookup(types.ChainID(c.GetChain()))
		if !ok {
			return "", fmt.Errorf("%w: chain %s not in the registry", ErrReport, c.GetChain())
		}
		id, err := cc.BlockHash(header)
		if err != nil || id != raw {
			return "", fmt.Errorf("%w: header of %s does not hash to its block", ErrReport, c.GetChain())
		}
		var hdr snp02.Header
		copy(hdr[:], header)
		if !snp02.IsBlock(h, hdr.Bits()) {
			return "", fmt.Errorf("%w: the parent proof of work does not meet %s's bits", ErrReport, c.GetChain())
		}
	}
	if len(aux) != 0 {
		return "", fmt.Errorf("%w: an aux header for a chain not in the receipt", ErrReport)
	}
	return claim[0], nil
}
