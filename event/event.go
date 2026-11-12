// Package event builds, parses, and verifies the Nostr events of the redesigned
// NIP-SN "proof of energy" family:
//
//   - 1733  Sharenote     — the core proof (NIP-SN §Sharenote), verified to the
//     A1 verdict {ATTRIBUTED, UNATTRIBUTED, REJECT, SKIP}.
//   - 1734  Work Offer    — issued work / challenge (SNP-02), with the normative
//     binding derivation and proof-of-templates check.
//   - 1735  Accounting    — aggregate | split | payout, discriminated by the
//     `acct` tag (SNP-03); the split reproduces the fixed-point
//     largest-remainder allocation.
//   - 10500 Identity      — role-neutral discovery profile (SNP-01).
//   - 20500 Telemetry     — live, advisory, ephemeral work-rate gauge (SNP-04).
//
// Each domain type exposes a builder returning a
// [github.com/ohstr/nmilat/nip01.Event] with its Kind, Content, and Tags set — the
// caller fills in CreatedAt and signs it — and a package-level Parse function.
// The Z-arithmetic (label↔target, difficulty, the reward split) lives in the
// parent package github.com/soprinter/go-sharenote.
//
// This package supersedes the pre-redesign mining-specific kinds (35500-35515,
// 10520/10521); those have been removed from the protocol.
package event

import (
	"errors"
	"math/big"
)

// two256 is the constant 2**256, the numerator of a proof's realized value
// D = 2**256 / to_int(H).
var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// The redesigned NIP-SN event kinds (§Event Kinds). Kind numbers are pinned.
const (
	KindSharenote  = 1733  // regular, immutable; the core proof of energy
	KindWorkOffer  = 1734  // regular, immutable; issued work / challenge (SNP-02)
	KindAccounting = 1735  // regular, immutable; aggregate | split | payout (SNP-03)
	KindIdentity   = 10500 // replaceable; role-neutral discovery profile (SNP-01)
	KindTelemetry  = 20500 // ephemeral; live advisory work-rate gauge (SNP-04)
)

// SchemaVersion is the current event schema version carried on the ["v", …] tag.
const SchemaVersion = "1"

// ErrNilEvent is returned by the Parse functions when passed a nil event.
var ErrNilEvent = errors.New("event: nil event")

// Verdict is the NIP-SN A1 outcome of verifying a Sharenote: whether a proof is
// valid energy, and whether that energy is attributable to a Nostr identity.
type Verdict int

const (
	// VerdictReject — dropped fail-closed: a bad signature, a non-canonical
	// preimage, invalid energy (H does not clear target), or a committed
	// identity that is not the signer. Never merely left uncredited.
	VerdictReject Verdict = iota
	// VerdictSkip — the verifier cannot evaluate the note (unknown preimage
	// version or unregistered algorithm). MUST NOT be treated as fraud.
	VerdictSkip
	// VerdictUnattributed — valid energy whose identity is bound only by the
	// event signature (a header-class Tier-1 share). Every per-identity use
	// (reputation, payout, single-use) MUST reject it.
	VerdictUnattributed
	// VerdictAttributed — valid energy AND the algorithm's identity binding
	// verifies and equals the signer. The only verdict a per-identity use
	// accepts.
	VerdictAttributed
)

// String renders the verdict as its NIP-SN name.
func (v Verdict) String() string {
	switch v {
	case VerdictAttributed:
		return "ATTRIBUTED"
	case VerdictUnattributed:
		return "UNATTRIBUTED"
	case VerdictReject:
		return "REJECT"
	case VerdictSkip:
		return "SKIP"
	default:
		return "UNKNOWN"
	}
}

// --- shared tag helpers ---

func findTag(tags [][]string, key string) []string {
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			return t
		}
	}
	return nil
}

func findAllTags(tags [][]string, key string) [][]string {
	var out [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			out = append(out, t)
		}
	}
	return out
}

func countTags(tags [][]string, key string) int {
	n := 0
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			n++
		}
	}
	return n
}

func tagValue(tags [][]string, key string) string {
	t := findTag(tags, key)
	if len(t) < 2 {
		return ""
	}
	return t[1]
}
