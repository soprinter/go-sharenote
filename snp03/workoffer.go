package snp03

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// WorkOffer is a kind-1734 Work Offer (SNP-03): the public, immutable template
// an issuer publishes — algorithm, difficulty floor, and an optional opaque
// template a conforming proof folds into its binding. An offer proves nothing by
// itself; only the Sharenote proves work.
type WorkOffer struct {
	// Algorithm is the required PoW function (`g`, exactly one): a conforming
	// share's committed algorithm MUST equal it.
	Algorithm string
	// Floor is the difficulty floor label `NNzcc` (`z`, exactly one, lowercase):
	// a conforming share's declared target MUST clear it. A floor only — never an
	// exact external target.
	Floor string
	// Content is the OPTIONAL offer body: the opaque template payload when
	// HasTemplate is set, otherwise a human description (or empty).
	Content string
	// HasTemplate marks Content as a foldable template (the `template` marker
	// tag). When set, a conforming binding folds the template:
	// SHA256(offer_id ‖ template). When clear, the binding is the bare offer id.
	HasTemplate bool
	// TemplateHash is the `sha256:<hex>` digest carried on the template marker,
	// for an integrity cross-check (set when HasTemplate).
	TemplateHash string
	// Expires is an OPTIONAL advisory expiry (Unix seconds); 0 omits it. It is
	// NOT NIP-40 — relays retain the offer past it so proof-of-templates keeps
	// working.
	Expires int64
}

// Event builds the immutable kind-1734 event. The `template` marker is emitted
// only when HasTemplate is set (its value is TemplateHash, defaulting to
// sha256:<hex of Content> when empty).
func (o WorkOffer) Event() (*nip01.Event, error) {
	if o.Algorithm == "" {
		return nil, errors.New("event: work offer needs exactly one algorithm (g)")
	}
	if o.Floor == "" {
		return nil, errors.New("event: work offer needs exactly one floor (z)")
	}
	if _, err := snp01.LabelToTarget(o.Floor); err != nil {
		return nil, fmt.Errorf("event: work offer floor %q is not a valid label: %w", o.Floor, err)
	}
	tags := [][]string{
		{"v", snp01.SchemaVersion},
		{"g", o.Algorithm},
		{"z", o.Floor},
	}
	if o.HasTemplate {
		marker := o.TemplateHash
		if marker == "" {
			sum := sha256.Sum256([]byte(o.Content))
			marker = "sha256:" + fmt.Sprintf("%x", sum[:])
		}
		tags = append(tags, []string{"template", marker})
	}
	if o.Expires > 0 {
		tags = append(tags, []string{"expires", strconv.FormatInt(o.Expires, 10)})
	}
	return &nip01.Event{Kind: snp01.KindWorkOffer, Content: o.Content, Tags: tags}, nil
}

// ParseWorkOffer decodes a kind-1734 event, requiring exactly one `g` and one
// `z` (SNP-03 V1). The template marker (if present) marks Content as foldable.
func ParseWorkOffer(ev *nip01.Event) (WorkOffer, error) {
	if ev == nil {
		return WorkOffer{}, snp01.ErrNilEvent
	}
	if ev.Kind != snp01.KindWorkOffer {
		return WorkOffer{}, fmt.Errorf("event: expected kind %d, got %d", snp01.KindWorkOffer, ev.Kind)
	}
	if countTags(ev.Tags, "g") != 1 {
		return WorkOffer{}, errors.New("event: work offer MUST carry exactly one g tag (V1)")
	}
	if countTags(ev.Tags, "z") != 1 {
		return WorkOffer{}, errors.New("event: work offer MUST carry exactly one z tag (V1)")
	}
	o := WorkOffer{
		Algorithm: tagValue(ev.Tags, "g"),
		Floor:     tagValue(ev.Tags, "z"),
		Content:   ev.Content,
	}
	if t := findTag(ev.Tags, "template"); t != nil {
		o.HasTemplate = true
		if len(t) > 1 {
			o.TemplateHash = t[1]
		}
	}
	if e := tagValue(ev.Tags, "expires"); e != "" {
		exp, err := strconv.ParseInt(e, 10, 64)
		if err != nil {
			return WorkOffer{}, fmt.Errorf("event: expires %q is not an integer: %w", e, err)
		}
		o.Expires = exp
	}
	return o, nil
}

// OfferBinding derives a conforming share's committed binding from the offer's
// 32-byte event id and, when the offer carries a template, the template bytes
// (SNP-03 §Binding Convention):
//
//	bare   (no template): binding = offer_id                    (32 bytes)
//	folded (template):    binding = SHA256(offer_id ‖ template) (32 bytes)
//
// A nil or empty template selects the bare form (matching vectors/check.py).
func OfferBinding(offerID, template []byte) []byte {
	if len(template) == 0 {
		return append([]byte(nil), offerID...)
	}
	sum := sha256.Sum256(append(append([]byte(nil), offerID...), template...))
	return sum[:]
}

// VerifyShare runs the proof-of-templates check (SNP-03 V2–V5) of a generic
// share against this offer, given the offer's 32-byte event id and the share's
// recomputed proof hash H. It returns nil when the share is **on-template**:
//
//	V2 committed algorithm == offer.g
//	V3 to_int(H) <= to_int(declared target)   (valid energy, big-endian)
//	V4 declared target clears the offer's z floor (to_int(target) <= to_int(target(z)))
//	V5 committed binding == OfferBinding(offer_id, template)
//
// Attribution (V6) is reported separately by [EvaluateSharenote]; this method is
// the on-template verdict only.
func (o WorkOffer) VerifyShare(offerID []byte, s snp01.Sharenote, h []byte) error {
	pre := s.Preimage
	// V2
	if pre.Algorithm != o.Algorithm {
		return fmt.Errorf("event: off-template: committed algorithm %q != offer g %q (V2)", pre.Algorithm, o.Algorithm)
	}
	// V3
	if new(big.Int).SetBytes(h).Cmp(new(big.Int).SetBytes(pre.Target)) > 0 {
		return errors.New("event: off-template: to_int(H) > to_int(declared target) (V3)")
	}
	// V4: a harder-or-equal declared target is a smaller integer than the floor.
	floorTarget, err := snp01.LabelToTarget(o.Floor)
	if err != nil {
		return fmt.Errorf("event: offer floor %q invalid: %w", o.Floor, err)
	}
	if new(big.Int).SetBytes(pre.Target).Cmp(floorTarget) > 0 {
		return errors.New("event: off-template: declared target does not clear the z floor (V4)")
	}
	// V5
	var template []byte
	if o.HasTemplate {
		template = []byte(o.Content)
	}
	want := OfferBinding(offerID, template)
	if !equalBytes(pre.Binding, want) {
		return errors.New("event: off-template: committed binding does not derive from the offer (V5)")
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
