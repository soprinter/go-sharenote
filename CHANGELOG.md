# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Migration to the redesigned SNP-01 "proof of energy" family (GOSN-0003/0004/0005),
reproducing the `nips/vectors/` conformance set. This supersedes the earlier
old-kind remediation staged here: the pre-redesign mining-specific kinds
(35500-35515, 10520/10521) are **removed** from the protocol.

### Added

- **Exact `label↔target` map and reward split (`sharenote`).** A canonical
  integer `label↔target` lattice — `LabelToTarget`, `TargetToLabel`,
  `DifficultyToLabel`, and the published scale table `S[0..99]` — matching
  `vectors/check.py` across the full `z ∈ [1,247]` bijection (GOSN-0004). The
  normative fixed-point largest-remainder split `LargestRemainderSplit` /
  `SplitReward` / `Weight` (SNP-01 §Z-Arithmetic / A6): slices sum **exactly** to
  the reward, ties broken by proof hash `H` ascending; it reproduces the golden
  `337008 / 483328 / 179664` of `accounting-split.json` (GOSN-0005). `Work.Payout`
  is unchanged (a floor-proportional slice — **not** a split).
- **Redesigned `event` package (GOSN-0003).** Builders, parsers, and verifiers
  for the five new kinds: Sharenote `1733` (SNOT §Preimage Serialization,
  `EvaluateSharenote` / `VerifySharenote` returning the A1 verdict
  `{ATTRIBUTED, UNATTRIBUTED, REJECT, SKIP}`), Work Offer `1734` (SNP-02;
  `OfferBinding` + `VerifyShare` proof-of-templates), Accounting `1735`
  (`aggregate` | `split` | `payout` by the `acct` tag, SNP-03; `Split.Verify`
  rejects a cooked split per-amount, A6), Identity `10500` (SNP-01; `#g`
  discovery + `ComputeStanding`), and Telemetry `20500` (SNP-04; self-describing
  sub-fields, omit-rej-when-zero, ignore-unknown). An Algorithm Registry
  (`sha256d`, `scrypt-1024/2048`, header-class `sha256d-btcheader[-id]`) fixes
  each entry's digest, orientation, and `commits_identity`.
- The redesign conformance vectors are vendored into `event/testdata/` and
  reproduced in `go test`: `sharenote-1733`, `sharenote-cli-cases`,
  `accounting-split`, `watchtower-accept-reject`, `snp01-identity`,
  `telemetry-20500`, `work-offer`.

### Changed

- **Per-SNP package layout (no root package).** The SDK is reshaped from the
  `sharenote` root package plus the `event` subpackage into one package per
  Sharenote Proposal, mirroring the nmilat convention: `snp01` (the core "Proof
  of Energy" — the Z-arithmetic merged with the core Sharenote `1733` event, the
  Algorithm Registry, and the SNOT §Preimage Serialization codec), `snp02`
  Identity (`10500`), `snp03` Work Offer (`1734`), `snp04` Accounting (`1735`),
  and `snp05` Telemetry (`20500`). Cross-package code imports
  `github.com/soprinter/go-sharenote/snp01`. This is a pure structural move — no
  behaviour, API-surface, or logic change. The event-layer SNP numbers shift +1
  accordingly (Identity SNP-01→02, Work Offer SNP-02→03, Accounting SNP-03→04,
  Telemetry SNP-04→05); SNP-10/11 are unchanged. The cross-SDK arithmetic parity
  fixtures stay at the repo-root `testdata/` (the canonical source the JS and
  Python SDKs read by path); the redesign conformance vectors move into each
  package's own `testdata/` (`snp01-identity.json` is renamed `snp02-identity.json`).
- **Labels are emitted lowercase** (SNP-01 §Wire Conventions "MUST emit
  lowercase"): `Note.Label` / `Note.String` now return `34z10`, and the float
  `+1e-9` epsilon in the label derivation is dropped in favour of the exact
  integer `target → label` map (GOSN-0004). `ParseLabel` still accepts any case;
  `FromComponents` now carries the exact canonical difficulty so a label is an
  exact round-trip.

### Removed

- The pre-redesign `event` types and kinds — `RawSharenote` (35510),
  `Invoice`/`Share` (35500-35505), `MinerIdentity`/`PoolIdentity` (10520/10521),
  `Telemetry` (35502), `OperatorMessage` (35515) — and the obsolete
  old-kind `validation_tests.json` fixture (operator messaging moves to NIP-17).

## [0.2.0] - 2026-11-02

Baseline of the redesigned, domain-oriented public API. The SDK is now
organised around what Sharenote users do — exact Z-arithmetic and building or
parsing SNP-01 Nostr events — instead of the old spec-numbered `snipXX`
packages. This release replaces the previous surface wholesale.

### Added

- Cohesive top-level package `sharenote` for the SNP-01 Z-arithmetic: the
  strongly typed, zero-value-friendly `Note` denomination, exact `math/big.Rat`
  aggregation (`Note.Add`, `Sum`, `Note.Sub`, `Note.Scale`, `Note.Ratio`), the
  `Work` accumulator, and `Work.Payout` implementing the proportional payout law
  with exact integer rounding.
- Strongly typed constructors (`ParseLabel`, `FromBits`, `FromComponents`,
  `FromCentBits`, `FromTarget`, `FromCompact`, `FromHashrate`) and target /
  compact-nBits conversion on `Note`.
- Display- and planning-only float helpers kept off the accounting path:
  `Note.Probability`, `Note.RequiredHashrate`, `Note.Estimate`, the
  `Reliability` presets, `FormatHashrate`, `ParseHashrate`, and
  `FormatProbability`.
- Sub-package `sharenote/event` with builders and parsers for every SNP-01 kind
  — miner identity (10520), pool identity (10521), unpaid/settled invoices
  (35500/35501), hashrate telemetry (35502), pending/finalized/payment shares
  (35503/35504/35505), raw sharenote / AuxPoW (35510), and operator messaging
  (35515) — plus `HeightHash`, `PendingShareID`, and `FinalizedShareID` helpers
  and per-type `Validate` methods for the §Validation Constraints rules.
- Runnable `Example` tests for the core and event packages, and the cross-SDK
  §Z-Arithmetic conformance vectors are asserted against the new API.

### Changed

- Event builders and parsers now follow the consolidated **SNP-01** spec
  exactly. In particular the raw sharenote (35510) and identity (10520/10521)
  events were rebuilt around the SNP-01 tag formats; the identity kinds moved
  from the former 35506/35507 to 10520/10521.

### Removed

- The spec-numbered packages `snip00`, `snip02`, `snip03`, `snip04`, `snip05`
  and the `internal/hash` and `internal/tags` packages. See the migration table
  in `README.md` for old-to-new name mappings.
- The `any`-typed note helpers (`EnsureNote`, variadic `CombineNotesSerial`,
  etc.) in favour of the strongly typed `Note` API.
