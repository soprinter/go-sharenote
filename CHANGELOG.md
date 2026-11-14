# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.1.1] - 2026-11-14

Follows the snps clarifications "batch 3" (snps `main` bea5d83); vectors synced (`snp08.json`: two asks expiring
together, a rumor without `d`). Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and
`scripts/parity/extra.json`.

### Changed

- `snp09.Origin`: the host is mapped by `internal/uts46` — UTS #46 non-transitional with CheckHyphens, CheckBidi,
  CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength, and IDNA2008 validity (NV8/XV8 code points refused, ranges
  generated from IdnaMappingTable.txt 18.0.0). `idna.Lookup` skipped VerifyDnsLength (`a..b`, overlong labels and a
  trailing dot passed) and accepted NV8/XV8 symbols (`☃`).
- `snp08`: an ask without a valid `d` (missing, not 64 lowercase hex) is dropped without any status (was refused
  `invalid-tag` with an empty `d`).
- `snp08.Rig.Tick` ends every expired ask before moving the queue: a second ask expiring at the same moment is
  never started.
- `snp09.ParsePrice` skips empty parameters (RFC 9110 §5.6.6) instead of refusing them.
- `snp01`: a read-back above `247z` is out of range (`FromTarget`/`FromWeight` return `ErrNoZBit`).

### Removed

- `snp03.ErrContent`: no rule returned it since a Pay announcement's `content` may be a description.

### Added

- `scripts/parity`: extra cases for every pinned host rule (underscore, hyphens, `--` in positions 3–4, NV8/XV8 and
  their A-labels, empty and overlong labels, a trailing dot, 253/254 octets, Bidi, CONTEXTO, bad Punycode, ordinary
  IDNs), asks without a valid `d`, and two asks ending together before a third runs; extra price cases report the
  re-serialized header (`size` only when not 256).
- Tests: recovery refuses at check 4, after checks 1–3; `snp04.CountsForReward` counts a note first seen at
  publication.

## [2.1.0] - 2026-11-14

Follows the snps clarifications "from the SDK redesign" and "batch 2" (M0.9), and adds the cross-SDK parity harness
(M1.7).

### Added

- `cmd/sharenote-vectors`: runs the SDK over an snps vector file (or `scripts/parity/extra.json`) and prints the
  canonical JSON of its outcomes.
- `scripts/parity`: `run.sh` runs the Go, JS (`sharenotejs`) and Python (`sharenotelib`) CLIs over every vector file
  and `extra.json` and fails on any difference; `README.md` defines each output; `genextra` generates `extra.json`
  (IDNA hosts, price headers with optional fields, provider `max`, the received-note rule, status shapes, a rig
  with a full queue, invoices, unpaid calls). CI runs it with the sibling repositories checked out.
- `snp04.CountsForReward`: a note counts for the reward when first seen at or after the offer's publication and
  strictly before `closes`.
- `snp03.Pay.Content`: a Pay announcement's description.
- `snp09.ErrUnpaid`: a call without notes is unpaid — `402` with the price and no `Sharenote-Error`.

### Changed

- `snp01`: check 1 requires a version byte after `SN4U` (a bare `SN4U` is REJECT at check 1, was check 4); a
  read-back above `247z` is out of range (`FromTarget`, `FromWeight` and `Tally.ZBit` return `ErrNoZBit`, new
  `MaxReadBackZ`).
- `snp03`: a provider's `max` must be at least 1 and each `price` must name an algorithm listed in `g`; a Pay
  announcement's content may be a description (was: must be empty).
- `snp07`: `Terms.Tip` is a `ChainEvents` id in display order, compared with `prev_block` byte-reversed (check 4).
- `snp08`: `Rig.Tick` ends every expired ask before it moves the queue, so an ask expiring together with the
  running one is never started; a `queue-full` refusal of a first version is not kept (the owner may send the ask again); the running
  ask's progress status carries `progress` only once it has notes; `ParseStatus` enforces the status shape — `g`
  and `z` exactly while queued or running, `queue` exactly while queued, `rate` only while running, `progress` with
  at least one note.
- `snp09`: empty `;` parameters in `Sharenote-Price` are skipped (RFC 9110 §5.6.6; were a syntax error);
  `Verifier.Pay` returns `ErrUnpaid` for a call without notes (was a refusal `amount` at check 8).

### Removed

- `snp03.ErrContent`: no rule checks a Pay announcement's content any more.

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
