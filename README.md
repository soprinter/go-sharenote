# go-sharenote

The reference Go SDK for [Sharenote](https://sharenote.xyz), the NIP-SN
proof-of-work bearer-note protocol. It gives you the exact Z-arithmetic that
makes notes comparable and summable, and builders and parsers for every NIP-SN
Nostr event.

> Pure standard library plus `golang.org/x/crypto` and `github.com/ohstr/nmilat`.

## Install

```bash
go get github.com/soprinter/go-sharenote
```

## Packages

| Import | What it does |
|--------|--------------|
| `github.com/soprinter/go-sharenote` | The Z-arithmetic: the `Note` denomination, exact difficulty/target maths, the canonical `label↔target` map, aggregation, the `Work` accumulator, and the normative `LargestRemainderSplit`. |
| `github.com/soprinter/go-sharenote/event` | Builders, parsers, and verifiers for the redesigned NIP-SN event kinds — Sharenote `1733`, Work Offer `1734`, Accounting `1735`, Identity `10500`, Telemetry `20500`. |

## Z-arithmetic (`sharenote`)

A [`Note`](https://pkg.go.dev/github.com/soprinter/go-sharenote#Note) is a
denomination of proof-of-work in Z-bits — the base-2 log of its continuous
difficulty. Its label (e.g. `34z10`) is a pricing-bucket floor, never a
verification value. Labels are emitted in lowercase (NIP-SN §Wire Conventions);
`ParseLabel` accepts any case.

```go
import "github.com/soprinter/go-sharenote"

n, _ := sharenote.ParseLabel("34.10Z")
fmt.Println(n.Label(), n.Z(), n.Cents()) // 34z10 34 10

// Aggregation happens in linear difficulty space, not by label.
total, _ := sharenote.Sum(
    sharenote.MustParseLabel("29Z50"),
    sharenote.MustParseLabel("29Z50"),
)
fmt.Println(total.Label()) // 30z50

// Planning helpers are explicitly float (display only).
hr, _ := n.RequiredHashrate(5*time.Second, sharenote.WithConfidence(0.95))
fmt.Println(sharenote.FormatHashrate(hr))
```

### Exact accounting, never `float64`

NIP-SN rule A1 forbids using `float64` as a sequential accumulator: summing
millions of micro-shares in IEEE-754 silently drops fractional hashes. Every
`Note` keeps its exact difficulty as a `math/big.Rat`, and all aggregation
(`Add`, `Sum`, `Sub`, `Scale`, and the `Work` accumulator) stays exact — a label
is derived only for display. Use `Work` to sum shares and slice a reward by the
proportional law:

```go
alpha := new(sharenote.Work).Add(minerNote)
var pool sharenote.Work
pool.AddRat(alpha.Rat()).AddRat(betaWork.Rat())

payout, _ := alpha.Payout(&pool, big.NewInt(312_500_000)) // exact base units
```

To apportion a reward across recipients exactly, use the normative fixed-point
largest-remainder split (NIP-SN §Z-Arithmetic / A6) — `Work.Payout` is a
floor-proportional slice that drops the rounding leftover and is **not** a split:

```go
hashes := []*big.Int{h1, h2, h3}                 // recomputed proof hashes H
amounts, _ := sharenote.SplitReward(big.NewInt(1_000_000), hashes)
// amounts sum EXACTLY to the reward; ties broken by H ascending.
```

## Building & verifying NIP-SN events (`event`)

The `event` package covers the redesigned "proof of energy" family: Sharenote
`1733`, Work Offer `1734`, Accounting `1735`, Identity `10500`, Telemetry
`20500`. Each domain type builds a `*nip01.Event` (you set `CreatedAt` and sign
it) and a `Parse*`/verify function returns the typed value or the A1 verdict.

```go
import "github.com/soprinter/go-sharenote/event"

// Verify a kind-1733 Sharenote → the A1 verdict
// {ATTRIBUTED, UNATTRIBUTED, REJECT, SKIP}.
verdict, h, _ := event.VerifySharenote(relayEvent)
if verdict == event.VerdictAttributed {
    // h is the recomputed proof hash; its value is D = 2^256 / to_int(h).
}

// Recompute a reward split and reject a cooked one (SNP-03 / A6).
split, _ := event.ParseSplit(relayEvent)
_ = split.Verify(hashesBySlice) // non-nil ⇒ amounts don't reproduce → reject
```

Event kinds covered: Sharenote `1733` (generic SNOT preimage; header-class
Tier-1 is UNATTRIBUTED), Work Offer `1734` (binding derivation +
proof-of-templates), Accounting `1735` (`aggregate` | `split` | `payout` by the
`acct` tag), Identity `10500` (discovery + computed standing), Telemetry
`20500`. The pre-redesign mining-specific kinds (35500–35515, 10520/10521) were
removed from the protocol.

## Migration from the `snipXX` packages (0.1.x → 0.2.0)

The spec-numbered packages are gone. The old numbering mapped to NIP-SN domain
concepts as follows.

| Old (`0.1.x`) | New (`0.2.0`) |
|---------------|---------------|
| `snip00.Sharenote` | `sharenote.Note` |
| `snip00.EnsureNote(x)` / `NoteFromZBits` | `sharenote.ParseLabel` / `FromBits` / `FromComponents` |
| `snip00.MustNoteFromZBits` | `sharenote.MustParseLabel` / `FromBits` |
| `snip00.NoteFromCentZBits` | `sharenote.FromCentBits` |
| `snip00.NBitsToSharenote` / `SharenoteToNBits` | `sharenote.FromCompact` / `Note.Compact` |
| `snip00.TargetFor` / `ContinuousDifficulty` | `Note.Target` / `sharenote.FromTarget` |
| `snip00.CombineNotesSerial(...)` | `sharenote.Sum(...)` / `Note.Add` |
| `snip00.NoteDifference` / `ScaleNote` / `DivideNotes` | `Note.Sub` / `Note.Scale` / `Note.Ratio` |
| `note.DifficultyRat()` | `Note.Difficulty()` |
| `snip00.CompareNotes` | `Note.Cmp` |
| `snip00.ProbabilityPerHash` / `ExpectedHashesForNote` | `Note.Probability` / `Note.ExpectedHashes` |
| `snip00.RequiredHashrate*` | `Note.RequiredHashrate` (opts: `WithConfidence`, `WithReliability`, `WithMultiplier`) |
| `snip00.MaxZBitsForHashrate` | `sharenote.MaxZBitsForHashrate` |
| `snip00.NoteFromHashrate` | `sharenote.FromHashrate` |
| `snip00.HashrateRangeForNote` | `sharenote.HashrateRangeForNote` (returns `sharenote.HashrateRange`) |
| `snip00.PlanSharenoteFromHashrate` | `sharenote.PlanSharenoteFromHashrate` (returns `sharenote.Plan`) |
| `snip00.EstimateNote` / `BillEstimate` | `Note.Estimate` / `sharenote.EstimateNotes` (batch) |
| `snip00.HumaniseHashrate` / `ParseHashrate` | `sharenote.FormatHashrate` / `ParseHashrate` |
| `snip00.ReliabilityOften95` (enum) | `sharenote.ReliabilityOften` (value) |

### Event layer: redesigned kinds

The `event` package was migrated off the pre-redesign mining-specific kinds onto
the "proof of energy" family. The old types and kinds are **removed**:

| Removed (pre-redesign) | New (NIP-SN redesign) |
|------------------------|-----------------------|
| `event.RawSharenote` (kind 35510, header + AuxPoW `w`) | `event.Sharenote` + `event.VerifySharenote` (kind 1733, SNOT preimage → A1 verdict) |
| — | `event.WorkOffer` (kind 1734, SNP-02; `OfferBinding` + `VerifyShare`) |
| `event.Invoice` / `event.Share` (35500–35505) | `event.Aggregate` / `event.Split` / `event.Payout` (kind 1735, SNP-03; `Split.Verify` reproduces A6) |
| `event.MinerIdentity` / `event.PoolIdentity` (10520/10521) | `event.Identity` (kind 10500, SNP-01; `ComputeStanding`) |
| `event.Telemetry` (kind 35502) | `event.Telemetry` (kind 20500, SNP-04; self-describing sub-fields) |
| `event.OperatorMessage` (35515) | removed — use NIP-17 encrypted DMs |

## Testing

```bash
go build ./... && go test ./... && go vet ./...
```

The cross-SDK arithmetic fixtures live in `testdata/` (a sha256 guard pins each),
and the redesigned-kind conformance vectors live in `event/testdata/`
(byte-identical copies of `nips/vectors/*.json`):

- `testdata/snip00_tests.json` — §Z-Arithmetic vectors (labels, combine,
  difference, scale, ratio).
- `testdata/sdk_edge_tests.json` — the D1–D4 edge vectors (comparison ordering,
  near-integer carry, exact fold composition, `int64` round-trip).
- `event/testdata/*.json` — the NIP-SN redesign vectors: `sharenote-1733`,
  `sharenote-cli-cases`, `accounting-split`, `watchtower-accept-reject`,
  `snp01-identity`, `telemetry-20500`, `work-offer`. The `sharenote`
  `LargestRemainderSplit` and `label↔target` maps are checked against the same
  vectors. (The pre-redesign `validation_tests.json`, which pinned the removed
  35500-series kinds, was retired with the migration.)

## License

Creative Commons CC0 1.0 Universal.
