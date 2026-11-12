// Package snp01 implements the core of the Sharenote protocol (SNP-01, the
// "Proof of Energy"): the exact Z-arithmetic — difficulty, density,
// denomination, and target maths that make proof-of-work notes comparable,
// summable, and verifiable — together with the core kind-1733 Sharenote event
// (build, parse, and the A1 verdict).
//
// A [Note] is a denomination of proof-of-work measured in Z-bits — the base-2
// logarithm of its continuous difficulty D (the hash-space inverse of a 256-bit
// target). A note carries a human-readable label such as "34Z10" (34 whole
// bits, 10 centi-bits) that acts as a pricing-bucket floor, never as a
// verification value.
//
// # Exact arithmetic
//
// Aggregating notes happens in linear difficulty space, not in log space:
// 1Z00 + 1Z00 == 2Z00, not "2Z00" by string concatenation. The SNP-01 spec
// (§Z-Arithmetic, rule A1) forbids using float64 as a sequential accumulator,
// because IEEE-754 precision loss silently drops fractional hashes when summing
// millions of micro-shares and reopens the halt-early attack.
//
// This package therefore does all accounting arithmetic with math/big: every
// [Note] keeps its exact difficulty as a [math/big.Rat], and [Note.Add],
// [Note.Sub], [Note.Scale], [Sum], and the [Work] accumulator operate on those
// rationals and round to a float label only for display. float64 appears only
// on explicit display and planning helpers ([Note.Probability],
// [Note.RequiredHashrate], [FormatHashrate], …), never on the accounting path.
//
// # Labels
//
// A label is derived from a target or difficulty by the canonical integer map
// of SNP-01 §Z-Arithmetic ([LabelToTarget], [TargetToLabel], [DifficultyToLabel]),
// with no floating-point divergence across platforms. Labels are emitted in
// lowercase ("34z10") per §Wire Conventions; [ParseLabel] accepts any case.
//
// # Reward splitting
//
// [LargestRemainderSplit] (and the convenience [SplitReward]) implement the
// fixed-point largest-remainder apportionment of SNP-01 §Z-Arithmetic / A6, so a
// reward splits exactly (Σ == reward) and bit-identically on every watchtower.
//
// # Building events
//
// The core Sharenote proof (kind 1733) is built, parsed, and verified in this
// package ([Sharenote], [EvaluateSharenote], [VerifySharenote], the Algorithm
// Registry, and the §Preimage Serialization codec). The other redesigned SNP-01
// event kinds live in sibling per-SNP packages:
//
//   - github.com/soprinter/go-sharenote/snp02 — Identity (kind 10500)
//   - github.com/soprinter/go-sharenote/snp03 — Work Offer (kind 1734)
//   - github.com/soprinter/go-sharenote/snp04 — Accounting (kind 1735)
//   - github.com/soprinter/go-sharenote/snp05 — Telemetry (kind 20500)
package snp01
