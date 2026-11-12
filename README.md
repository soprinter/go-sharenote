# go-sharenote

The reference Go SDK for [Sharenote](https://snp01.xyz), the SNP-01
proof-of-work bearer-note protocol. It gives you the exact Z-arithmetic that
makes notes comparable and summable, and builders and parsers for every SNP-01
Nostr event.

> Pure standard library plus `golang.org/x/crypto` and `github.com/ohstr/nmilat`.

## Install

```bash
go get github.com/soprinter/go-sharenote/snp01
```

## Packages

The SDK is laid out one package per Sharenote Proposal (SNP), with no root
package. Cross-package references import `.../snp01`.

| Import | What it does |
|--------|--------------|
| `github.com/soprinter/go-sharenote/snp01` | SNP-01 core "Proof of Energy": the Z-arithmetic (the `Note` denomination, exact difficulty/target maths, the canonical `label↔target` map, aggregation, the `Work` accumulator, and the normative `LargestRemainderSplit`) plus the core Sharenote `1733` event (build/parse/verify, the Algorithm Registry, and the SNOT preimage codec). |
| `github.com/soprinter/go-sharenote/snp02` | SNP-02 Identity (`10500`): role-neutral discovery profile and computed standing. |
| `github.com/soprinter/go-sharenote/snp03` | SNP-03 Work Offer (`1734`): binding derivation and the proof-of-templates check. |
| `github.com/soprinter/go-sharenote/snp04` | SNP-04 Accounting (`1735`): `aggregate` \| `split` \| `payout` by the `acct` tag. |
| `github.com/soprinter/go-sharenote/snp05` | SNP-05 Telemetry (`20500`): live, advisory, ephemeral work-rate gauge. |

## Z-arithmetic (`snp01`)

A [`Note`](https://pkg.go.dev/github.com/soprinter/go-sharenote#Note) is a
denomination of proof-of-work in Z-bits — the base-2 log of its continuous
difficulty. Its label (e.g. `34z10`) is a pricing-bucket floor, never a
verification value. Labels are emitted in lowercase (SNP-01 §Wire Conventions);
`ParseLabel` accepts any case.

```go
import "github.com/soprinter/go-sharenote/snp01"

n, _ := snp01.ParseLabel("34.10Z")
fmt.Println(n.Label(), n.Z(), n.Cents()) // 34z10 34 10

// Aggregation happens in linear difficulty space, not by label.
total, _ := snp01.Sum(
    snp01.MustParseLabel("29Z50"),
    snp01.MustParseLabel("29Z50"),
)
fmt.Println(total.Label()) // 30z50

// Planning helpers are explicitly float (display only).
hr, _ := n.RequiredHashrate(5*time.Second, snp01.WithConfidence(0.95))
fmt.Println(snp01.FormatHashrate(hr))
```

### Exact accounting, never `float64`

SNP-01 rule A1 forbids using `float64` as a sequential accumulator: summing
millions of micro-shares in IEEE-754 silently drops fractional hashes. Every
`Note` keeps its exact difficulty as a `math/big.Rat`, and all aggregation
(`Add`, `Sum`, `Sub`, `Scale`, and the `Work` accumulator) stays exact — a label
is derived only for display. Use `Work` to sum shares and slice a reward by the
proportional law:

```go
alpha := new(snp01.Work).Add(minerNote)
var pool snp01.Work
pool.AddRat(alpha.Rat()).AddRat(betaWork.Rat())

payout, _ := alpha.Payout(&pool, big.NewInt(312_500_000)) // exact base units
```

To apportion a reward across recipients exactly, use the normative fixed-point
largest-remainder split (SNP-01 §Z-Arithmetic / A6) — `Work.Payout` is a
floor-proportional slice that drops the rounding leftover and is **not** a split:

```go
hashes := []*big.Int{h1, h2, h3}                 // recomputed proof hashes H
amounts, _ := snp01.SplitReward(big.NewInt(1_000_000), hashes)
// amounts sum EXACTLY to the reward; ties broken by H ascending.
```

## Building & verifying SNP-01 events (`snp01`–`snp05`)

The per-SNP packages cover the redesigned "proof of energy" family: Sharenote
`1733` (`snp01`), Identity `10500` (`snp02`), Work Offer `1734` (`snp03`),
Accounting `1735` (`snp04`), Telemetry `20500` (`snp05`). Each domain type builds
a `*nip01.Event` (you set `CreatedAt` and sign it) and a `Parse*`/verify function
returns the typed value or the A1 verdict.

```go
import "github.com/soprinter/go-sharenote/snp01"

// Verify a kind-1733 Sharenote → the A1 verdict
// {ATTRIBUTED, UNATTRIBUTED, REJECT, SKIP}.
verdict, h, _ := snp01.VerifySharenote(relayEvent)
if verdict == snp01.VerdictAttributed {
    // h is the recomputed proof hash; its value is D = 2^256 / to_int(h).
}
```

```go
import "github.com/soprinter/go-sharenote/snp04"

// Recompute a reward split and reject a cooked one (SNP-04 / A6).
split, _ := snp04.ParseSplit(relayEvent)
_ = split.Verify(hashesBySlice) // non-nil ⇒ amounts don't reproduce → reject
```

Event kinds covered: Sharenote `1733` (`snp01`; generic SNOT preimage,
header-class Tier-1 is UNATTRIBUTED), Identity `10500` (`snp02`; discovery +
computed standing), Work Offer `1734` (`snp03`; binding derivation +
proof-of-templates), Accounting `1735` (`snp04`; `aggregate` | `split` | `payout`
by the `acct` tag), Telemetry `20500` (`snp05`). The pre-redesign
mining-specific kinds (35500–35515, 10520/10521) were removed from the protocol.

## Migration from the `snipXX` packages (0.1.x → 0.2.0)

The spec-numbered packages are gone. The old numbering mapped to SNP-01 domain
concepts as follows.

| Old (`0.1.x`) | New (current) |
|---------------|---------------|
| `snip00.Sharenote` | `snp01.Note` |
| `snip00.EnsureNote(x)` / `NoteFromZBits` | `snp01.ParseLabel` / `FromBits` / `FromComponents` |
| `snip00.MustNoteFromZBits` | `snp01.MustParseLabel` / `FromBits` |
| `snip00.NoteFromCentZBits` | `snp01.FromCentBits` |
| `snip00.NBitsToSharenote` / `SharenoteToNBits` | `snp01.FromCompact` / `Note.Compact` |
| `snip00.TargetFor` / `ContinuousDifficulty` | `Note.Target` / `snp01.FromTarget` |
| `snip00.CombineNotesSerial(...)` | `snp01.Sum(...)` / `Note.Add` |
| `snip00.NoteDifference` / `ScaleNote` / `DivideNotes` | `Note.Sub` / `Note.Scale` / `Note.Ratio` |
| `note.DifficultyRat()` | `Note.Difficulty()` |
| `snip00.CompareNotes` | `Note.Cmp` |
| `snip00.ProbabilityPerHash` / `ExpectedHashesForNote` | `Note.Probability` / `Note.ExpectedHashes` |
| `snip00.RequiredHashrate*` | `Note.RequiredHashrate` (opts: `WithConfidence`, `WithReliability`, `WithMultiplier`) |
| `snip00.MaxZBitsForHashrate` | `snp01.MaxZBitsForHashrate` |
| `snip00.NoteFromHashrate` | `snp01.FromHashrate` |
| `snip00.HashrateRangeForNote` | `snp01.HashrateRangeForNote` (returns `snp01.HashrateRange`) |
| `snip00.PlanSharenoteFromHashrate` | `snp01.PlanSharenoteFromHashrate` (returns `snp01.Plan`) |
| `snip00.EstimateNote` / `BillEstimate` | `Note.Estimate` / `snp01.EstimateNotes` (batch) |
| `snip00.HumaniseHashrate` / `ParseHashrate` | `snp01.FormatHashrate` / `ParseHashrate` |
| `snip00.ReliabilityOften95` (enum) | `snp01.ReliabilityOften` (value) |

### Event layer: redesigned kinds

The old `event` package was migrated off the pre-redesign mining-specific kinds
onto the "proof of energy" family and split into per-SNP packages. The old types
and kinds are **removed**:

| Removed (pre-redesign) | New (SNP-01 redesign) |
|------------------------|-----------------------|
| `event.RawSharenote` (kind 35510, header + AuxPoW `w`) | `snp01.Sharenote` + `snp01.VerifySharenote` (kind 1733, SNOT preimage → A1 verdict) |
| — | `snp03.WorkOffer` (kind 1734, SNP-03; `OfferBinding` + `VerifyShare`) |
| `event.Invoice` / `event.Share` (35500–35505) | `snp04.Aggregate` / `snp04.Split` / `snp04.Payout` (kind 1735, SNP-04; `Split.Verify` reproduces A6) |
| `event.MinerIdentity` / `event.PoolIdentity` (10520/10521) | `snp02.Identity` (kind 10500, SNP-02; `ComputeStanding`) |
| `event.Telemetry` (kind 35502) | `snp05.Telemetry` (kind 20500, SNP-05; self-describing sub-fields) |
| `event.OperatorMessage` (35515) | removed — use NIP-17 encrypted DMs |

## Testing

```bash
go build ./... && go test ./... && go vet ./...
```

The cross-SDK arithmetic fixtures stay at the repo-root `testdata/` (a sha256
guard pins each) — the canonical parity source the JS and Python SDKs also read
by path. The redesigned-kind conformance vectors live in each SNP package's own
`testdata/` (byte-identical copies of `nips/vectors/*.json`):

- `testdata/snip00_tests.json` — §Z-Arithmetic vectors (labels, combine,
  difference, scale, ratio).
- `testdata/sdk_edge_tests.json` — the D1–D4 edge vectors (comparison ordering,
  near-integer carry, exact fold composition, `int64` round-trip).
- `snp01/testdata/*.json` — `sharenote-1733`, `sharenote-cli-cases`.
- `snp02/testdata/snp02-identity.json`, `snp03/testdata/work-offer.json`,
  `snp04/testdata/{accounting-split,watchtower-accept-reject}.json`,
  `snp05/testdata/telemetry-20500.json` — the per-SNP redesign vectors. The
  `snp01` `LargestRemainderSplit` and `label↔target` maps are checked against the
  same vectors. (The pre-redesign `validation_tests.json`, which pinned the
  removed 35500-series kinds, was retired with the migration.)

## License

Creative Commons CC0 1.0 Universal.
