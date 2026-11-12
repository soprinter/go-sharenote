package event

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/ohstr/nmilat/nip01"
	sharenote "github.com/soprinter/go-sharenote"
)

// Sharenote is a generic kind-1733 proof of energy (NIP-SN §Sharenote): the
// committed SNOT [Preimage] plus the OPTIONAL advisory pointers. Its `content`
// is the lowercase hex of the preimage; its proof hash H is recomputed from that
// content and carries no tag.
type Sharenote struct {
	// Preimage is the committed §Preimage Serialization record (version,
	// algorithm, identity, target, binding, nonce).
	Preimage Preimage
	// OfferID, when set, adds an advisory ["o", <offer id>] tag so a watchtower
	// can discover the share by offer (SNP-02). It is never trusted in place of
	// the committed binding.
	OfferID string
	// Refs are advisory ["r", <target-id>, <relation?>] attachments — targets a
	// free note declares it backs (SNP-11). Discovery only; never committed,
	// verified, or valued.
	Refs [][]string
}

// Event builds the kind-1733 event: `content` is the canonical preimage hex, and
// the advisory tags are `["v","1"]`, `["g",<algorithm>]`, `["z",<label>]`
// (derived from the committed target, lowercase), plus any `o`/`r`. The caller
// sets CreatedAt and signs; the signer MUST be the committed identity for an
// ATTRIBUTED verdict.
func (s Sharenote) Event() (*nip01.Event, error) {
	raw, err := s.Preimage.Serialize()
	if err != nil {
		return nil, err
	}
	label := sharenote.TargetToLabel(new(big.Int).SetBytes(s.Preimage.Target))
	tags := [][]string{
		{"v", SchemaVersion},
		{"g", s.Preimage.Algorithm},
		{"z", label},
	}
	if s.OfferID != "" {
		tags = append(tags, []string{"o", s.OfferID})
	}
	for _, r := range s.Refs {
		tags = append(tags, append([]string{"r"}, r...))
	}
	return &nip01.Event{Kind: KindSharenote, Content: hex.EncodeToString(raw), Tags: tags}, nil
}

// ParseSharenote decodes a generic kind-1733 event into its [Sharenote],
// enforcing the canonical preimage (no trailing bytes, lowercase algorithm). An
// unknown preimage version is returned as a SKIP error ([IsSkip]). It does not
// evaluate the proof — use [EvaluateSharenote] or [VerifySharenote].
func ParseSharenote(ev *nip01.Event) (Sharenote, error) {
	if ev == nil {
		return Sharenote{}, ErrNilEvent
	}
	if ev.Kind != KindSharenote {
		return Sharenote{}, fmt.Errorf("event: expected kind %d, got %d", KindSharenote, ev.Kind)
	}
	raw, err := hex.DecodeString(ev.Content)
	if err != nil {
		return Sharenote{}, fmt.Errorf("event: sharenote content is not valid hex: %w", err)
	}
	pre, err := ParsePreimage(raw)
	if err != nil {
		return Sharenote{}, err
	}
	s := Sharenote{Preimage: pre, OfferID: tagValue(ev.Tags, "o")}
	for _, r := range findAllTags(ev.Tags, "r") {
		if len(r) > 1 {
			s.Refs = append(s.Refs, append([]string(nil), r[1:]...))
		}
	}
	return s, nil
}

// EvaluateSharenote applies NIP-SN A1 checks 2–4 (canonical re-hash, work, and
// attribution) to a kind-1733 event and returns the verdict with the recomputed
// proof hash H. It does NOT check the event signature (check 1) — a consumer
// that needs the full gate uses [VerifySharenote]; a watchtower that verified
// signatures at ingest uses this. The returned error explains a REJECT/SKIP and
// is nil for ATTRIBUTED/UNATTRIBUTED.
//
// A generic algorithm hashes the committed preimage and compares big-endian;
// its committed identity MUST equal the event pubkey. A header-class algorithm
// (SNP-10) hashes the raw `content` header; Tier-1 (commits_identity=false) is
// UNATTRIBUTED, and the Tier-2 path (commits_identity=true) runs the coinbase +
// merkle inclusion proof — ATTRIBUTED when the branch folds to the header's
// merkle root and the coinbase-committed pubkey equals the signer, else a
// fail-closed REJECT.
func EvaluateSharenote(ev *nip01.Event) (verdict Verdict, h []byte, err error) {
	if ev == nil {
		return VerdictReject, nil, ErrNilEvent
	}
	if ev.Kind != KindSharenote {
		return VerdictReject, nil, fmt.Errorf("event: expected kind %d, got %d", KindSharenote, ev.Kind)
	}
	raw, decErr := hex.DecodeString(ev.Content)
	if decErr != nil {
		return VerdictReject, nil, fmt.Errorf("event: content is not valid hex: %w", decErr)
	}
	pubkey, pkErr := hex.DecodeString(ev.PubKey)
	if pkErr != nil || len(pubkey) != 32 {
		return VerdictReject, nil, errors.New("event: event pubkey must be 32-byte hex")
	}

	// A generic Sharenote's content is the SNOT preimage; a header-class share's
	// content is a raw chain header (no MAGIC). The MAGIC self-identifies.
	if len(raw) >= 4 && bytes.Equal(raw[:4], snotMagic) {
		return evaluateGeneric(raw, pubkey)
	}
	return evaluateHeaderClass(ev, raw, pubkey)
}

func evaluateGeneric(raw, pubkey []byte) (Verdict, []byte, error) {
	pre, err := ParsePreimage(raw)
	if err != nil {
		if IsSkip(err) {
			return VerdictSkip, nil, err
		}
		return VerdictReject, nil, err // non-canonical
	}
	alg, ok := LookupAlgorithm(pre.Algorithm)
	if !ok {
		return VerdictSkip, nil, &SkipError{reason: fmt.Sprintf("unknown algorithm %q", pre.Algorithm)}
	}
	h, err := alg.Hash(raw)
	if err != nil {
		return VerdictReject, nil, err
	}
	// A1 check 3 — work: to_int(H) <= to_int(target), big-endian for a generic
	// algorithm.
	if new(big.Int).SetBytes(h).Cmp(new(big.Int).SetBytes(pre.Target)) > 0 {
		return VerdictReject, h, errors.New("event: invalid energy: to_int(H) > to_int(target)")
	}
	// A1 check 4 — attribution. A generic algorithm commits identity.
	if !alg.CommitsIdentity {
		return VerdictUnattributed, h, nil
	}
	if !bytes.Equal(pre.Identity, pubkey) {
		return VerdictReject, h, errors.New("event: forged identity: committed identity != signer (REJECT, fail-closed)")
	}
	return VerdictAttributed, h, nil
}

func evaluateHeaderClass(ev *nip01.Event, raw, pubkey []byte) (Verdict, []byte, error) {
	g := tagValue(ev.Tags, "g")
	alg, ok := LookupAlgorithm(g)
	if !ok {
		return VerdictSkip, nil, &SkipError{reason: fmt.Sprintf("unknown algorithm %q", g)}
	}
	h, err := alg.Hash(raw)
	if err != nil {
		return VerdictReject, nil, err
	}
	// Work check against the declared `target` tag, when present (orientation per
	// the registry entry). A missing target leaves the work bound to the
	// coordinator (SNP-10); the attribution verdict still applies.
	if tv := tagValue(ev.Tags, "target"); tv != "" {
		target, ok := new(big.Int).SetString(tv, 16)
		if !ok {
			return VerdictReject, h, fmt.Errorf("event: target tag %q is not hex", tv)
		}
		if toInt(h, alg.LittleEndian).Cmp(target) > 0 {
			return VerdictReject, h, errors.New("event: invalid energy: to_int(H) > to_int(target)")
		}
	}
	if !alg.CommitsIdentity {
		// Tier-1 (sha256d-btcheader): bound by the event signature only.
		return VerdictUnattributed, h, nil
	}
	// Tier-2 (sha256d-btcheader-id): attribution requires the coinbase + merkle
	// inclusion proof (SNP-10 §Inclusion-proof verification). Step 1 (work) ran
	// above when a target tag is present; steps 2–3 run here.
	return verifyTier2Inclusion(ev, raw, pubkey, h)
}

// snidMarker domain-separates the Sharenote identity commitment a Tier-2 coinbase
// embeds in its scriptSig: SNID ‖ pubkey(32) ‖ binding(32) (SNP-10 §Attribution
// tiers). The verifier scans the coinbase bytes for it.
var snidMarker = []byte("SNID") // 53 4E 49 44

// verifyTier2Inclusion runs SNP-10 §Inclusion-proof verification steps 2–3 for a
// header-class Tier-2 share: it folds the coinbase up the merkle branch to the
// header's merkle-root field (bytes [36:68]) and reads the committed pubkey out of
// the coinbase scriptSig. It returns ATTRIBUTED only when the branch folds to the
// header root AND the committed pubkey equals the event signer; a missing
// coinbase/commitment, a branch that does not fold to the root, or a committed
// identity that is not the signer is a fail-closed REJECT (NIP-SN A1 default).
//
// The coinbase is transaction index 0, so every fold concatenates the sibling on
// the right: acc = sha256d(acc ‖ sibling). All hashes stay in the chain's internal
// byte order (the block-hash hex humans read is the display reversal, not used here).
func verifyTier2Inclusion(ev *nip01.Event, header, signer, h []byte) (Verdict, []byte, error) {
	if len(header) < 68 {
		return VerdictReject, h, errors.New("event: Tier-2 header shorter than 68 bytes (no merkle-root field); fail-closed REJECT")
	}
	cbHex := tagValue(ev.Tags, "coinbase")
	if cbHex == "" {
		return VerdictReject, h, errors.New("event: Tier-2 share missing its coinbase tag; fail-closed REJECT")
	}
	coinbase, err := hex.DecodeString(cbHex)
	if err != nil {
		return VerdictReject, h, fmt.Errorf("event: Tier-2 coinbase is not hex: %w", err)
	}
	// Step 2 — fold the coinbase up the branch to a root and compare the header's
	// committed merkle-root field.
	acc, err := sha256d(coinbase)
	if err != nil {
		return VerdictReject, h, err
	}
	if branch := findTag(ev.Tags, "branch"); len(branch) > 1 {
		for _, sibHex := range branch[1:] {
			sib, err := hex.DecodeString(sibHex)
			if err != nil {
				return VerdictReject, h, fmt.Errorf("event: Tier-2 branch sibling is not hex: %w", err)
			}
			if len(sib) != 32 {
				return VerdictReject, h, fmt.Errorf("event: Tier-2 branch sibling must be 32 bytes, got %d", len(sib))
			}
			acc, err = sha256d(append(append(make([]byte, 0, 64), acc...), sib...))
			if err != nil {
				return VerdictReject, h, err
			}
		}
	}
	if !bytes.Equal(acc, header[36:68]) {
		return VerdictReject, h, errors.New("event: Tier-2 merkle branch does not fold to the header merkle root; fail-closed REJECT")
	}
	// Step 3 — read SNID ‖ pubkey ‖ binding from the coinbase scriptSig and check
	// the committed pubkey is the event signer.
	committed, ok := readCoinbaseIdentity(coinbase)
	if !ok {
		return VerdictReject, h, errors.New("event: Tier-2 coinbase carries no SNID identity commitment; fail-closed REJECT")
	}
	if !bytes.Equal(committed, signer) {
		return VerdictReject, h, errors.New("event: Tier-2 committed pubkey != event signer; fail-closed REJECT")
	}
	return VerdictAttributed, h, nil
}

// readCoinbaseIdentity locates the SNID ‖ pubkey(32) ‖ binding(32) commitment in a
// coinbase and returns the 32-byte committed pubkey. ok is false when the marker
// is absent or the 32-byte pubkey that must follow it is truncated.
func readCoinbaseIdentity(coinbase []byte) (pubkey []byte, ok bool) {
	i := bytes.Index(coinbase, snidMarker)
	if i < 0 {
		return nil, false
	}
	start := i + len(snidMarker)
	if start+32 > len(coinbase) {
		return nil, false
	}
	return coinbase[start : start+32], true
}

// toInt reads a 32-byte digest as an integer in the given orientation: big-endian
// (generic) or little-endian (a header-class chain's own orientation).
func toInt(h []byte, littleEndian bool) *big.Int {
	if !littleEndian {
		return new(big.Int).SetBytes(h)
	}
	r := make([]byte, len(h))
	for i := range h {
		r[len(h)-1-i] = h[i]
	}
	return new(big.Int).SetBytes(r)
}

// VerifySharenote is the full NIP-SN A1 gate on a kind-1733 event: it checks the
// event's NIP-01 signature (check 1 / A4) and then [EvaluateSharenote] (checks
// 2–4), returning the verdict and the recomputed proof hash H. A signature that
// does not verify is a REJECT.
func VerifySharenote(ev *nip01.Event) (Verdict, []byte, error) {
	if ev == nil {
		return VerdictReject, nil, ErrNilEvent
	}
	// nip01.Verify checks format, recomputes the id from the event's own fields,
	// and verifies the schnorr signature; a tampered-after-signing event fails the
	// id match. No nonce tag rides a Sharenote, so the NIP-13 PoW path is inert.
	if err := ev.Verify(); err != nil {
		return VerdictReject, nil, fmt.Errorf("event: invalid NIP-01 signature (A4): %w", err)
	}
	return EvaluateSharenote(ev)
}
