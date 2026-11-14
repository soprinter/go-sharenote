# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-11-14

The SDK is rebuilt from the Sharenote Proposals series (SNP-01 … SNP-09) alone, one package per SNP, and tested
against the shared conformance vectors of `snps/vectors`. The API is new; nothing of the earlier surface remains.

### Changed

- **Module path `github.com/soprinter/go-sharenote/v2`** — the major version moves past `v1.0.0`, so Go's semantic
  import versioning requires the `/v2` suffix.

### Added

- `snp01` Proof of Energy: the SN4U record (encode, parse, verify with the ATTRIBUTED / REJECT / SKIP verdicts of
  checks 1–6, the first failing check deciding), the algorithm registry (`sha256d`, `scrypt`) with `Register` as
  the hook for SNP-02, exact Z-bit arithmetic (integer scale table, target, weight, read-back, `Tally`, `Split`), the
  unsigned `kind:1723` event and relay acceptance. Allocation-free verification on byte slices, including a pooled
  scrypt cross-checked against `golang.org/x/crypto/scrypt`.
- `snp02` Z-Chain: `sha256d-aux` and `scrypt-aux`, coinbase parsing, commitment, slot, aux trees, branches, proof
  pack/unpack, merged-note build and verify (steps 1–4, the three locks of one record per header), hashrate from
  shares.
- `snp03` Announcement (`31724`, `31725`, `31726`), `snp04` Work Offer (`1726`), `snp05` Payout Receipts (`1727`,
  audit findings, destination request, BOLT11 exact amount), `snp06` Mining Providers, `snp07` Node Service
  Providers (gRPC code generated from `snp07.proto`, job assembly, client checks, NIP-98 call auth), `snp08` Ask
  (rumors, `Apply`, the `Rig` engine, NIP-59 gift wrap), `snp09` Access Paid in Work (price header, binding, caller
  proof, service checks, epochs), and `nip98`.
- `testdata/vectors` (copied from `snps`), `scripts/check-vectors.sh` and a sync test; unit, property and fuzz
  tests; benchmarks for verification.

### Removed

- Every package no SNP defines: the old `snp01` (SNOT preimage, kind `1733`, float planning helpers), `snp02`
  Identity (`10500`), `snp03` Work Offer (`1734`), `snp04` Accounting (`1735`), `snp05` Telemetry (`20500`), and
  their legacy test data. The `github.com/ohstr/nmilat` dependency and its local `replace` are gone.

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
