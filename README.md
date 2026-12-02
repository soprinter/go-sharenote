# go-sharenote

The Go SDK for **Sharenote**, the proof-of-energy protocol of the Sharenote Proposals (SNP-01 … SNP-09). It is
built from the SNP specs alone and checked against their shared conformance vectors, the same files the
TypeScript (`sharenotejs`) and Python (`sharenotelib`) SDKs pass.

```bash
go get github.com/soprinter/go-sharenote/v2
```

## Packages

One package per SNP, the same names in every SDK:

| Import (`github.com/soprinter/go-sharenote/v2/…`) | SNP | What it does |
|---|---|---|
| `snp01` | Proof of Energy | the SN4U record (encode, parse, verify — verdicts ATTRIBUTED / REJECT / SKIP, checks 1–6), the algorithm registry (`sha256d`, `scrypt`), exact Z-bit arithmetic (scale table, target, weight, read-back, `Tally`, `Split`), the unsigned `kind:1723` note event and relay acceptance |
| `snp02` | Z-Chain | `sha256d-aux` / `scrypt-aux` (registered into `snp01` on import), the z-chain header and hash, slot of chain id `0x534E`, aux trees and branches, the 44-byte commitment, coinbase parsing, the proof layout, merged-note build and verify, hashrate from shares |
| `snp03` | Announcement | provider (`31724`, with its `payment` tag), NSP (`31725`: `NspTerms` protojson, proto `snp03/proto`, generated `snp03/snp03v1`; strict parse by scope, usable groups, versions, group ids per announcer, `AutoAcceptable`) and pay (`31726`) announcements: build, parse, validate, addresses, expiration; withdrawal by kind:5 deletion (`Live`) |
| `snp04` | Work Offer | the `kind:1726` offer: build and validity rules (`pricing` pot / per_note, `stratum`), the answering checks (incl. `target` / `via`), contributions and the reward split; per_note periods, the cap in list order, part amounts, an `ln:` guest's pay; guest usernames and options |
| `snp05` | Payout Receipts | the `kind:1727` pot receipt (`reward`, `closed`, cutoff) and per_note parts (`period`, `part`, `final`, `cap_applied`), their audits with every finding (provably false, equivocation, unverified, omission, late); zaps: the canonical zap-request serialization, the payer's invoice check, the payee's received rule; `settles` tags (a range among them) and payout checks |
| `snp06` | Mining Providers | order (`1724`), quote (`1725`, an amount in msat) and status (`1731`) rumors over relays; the cost cap and the quote check; where a quote is paid and its zap request; payments matched by the provider's wallet (taken, or held for refund); the provider's `Decide` and order book (`Provider`), the customer's view (`Customer`), and the delivery checks |
| `snp07` | Node Service Providers | the `sharenote.snp07.v1.Templates` gRPC service (generated in `snp07/snp07v1`): template delivery (Full, AuxRef, AuxDelta), client checks 1–7 and the tip rule, job assembly, the NSP's block check, signed submission receipts and the kind:1736 block report, access (order fit, crediting, adjustments, state digest), refusal codes and classes, NIP-98 over the exact request bytes; `snp07/snp07test` builds fixtures and the SNP-07 vectors |
| `snp08` | Ask | ask (`1728`), status (`1729`), report request and report (`1730`); `Apply` and the `Rig` queue engine; NIP-59 gift wrap (nmilat `nip59`) |
| `types` | — | `sharenote.types.v1` (generated in `types/typesv1`): the chain registry keyed by `ChainID` (the z-chain and the six chains on main net and regtest — genesis, roles, AuxPoW chain id and chain-id mask, merge scheme, parent gate, required capabilities, P2PKH / P2WPKH address formats, decimals, subsidy schedule, target interval, block-hash function), group validation (`Registry.CheckGroup`: roles, gates, mask aliasing, aux tree height cap 8, safe version mask), payout-script and address checks, and chain-tagged integer `Amount`s |
| `snp09` | Access Paid in Work | the `Sharenote-Price` header, the payment binding, the caller proof (`Sharenote-Auth`), service checks 1–10 over a spent-set, epochs |

## Reading events from a wire

Every typed reader (`snp03.ParseNSP`, `snp05` receipts, `snp07.VerifyBlockReport`, `snp08.ParseReport`, …) takes a
`*nip01.Event` and checks it as it stands. An event that came over a relay, an HTTP body or a NIP-44 plaintext must
first be read from its **text** with `snp01.ReadEvent` (SNP-01 §Reading JSON and §Reading an event): valid UTF-8,
keys exact and each once, integer literals, kind 0…65535, at most 64 levels and 65 536 values. A general JSON decoder
— nmilat's relay client and `encoding/json` included — folds key case and keeps the last of two keys, so it reads a
text carrying `"content":"fee 0%"` and `"Content":"fee 10%"` as one event where another SDK sees another or none.
`snp08.UnwrapWith` already reads seals and rumors this way; `evt.CheckSigned` (used by every reader) refuses an
object no strict text gives (a kind outside 0…65535, a string that is not UTF-8).

## Verifying a note

```go
import (
	"github.com/soprinter/go-sharenote/v2/snp01"
	_ "github.com/soprinter/go-sharenote/v2/snp02" // also verify merged (-aux) notes
)

n, err := snp01.Verify(record) // record checks 1–5
switch snp01.VerdictOf(err) {
case snp01.Attributed:
	fmt.Println(n.Algorithm, n.ZBit, n.Key()) // worth n.ZBit, credited to n.Identity
case snp01.Reject, snp01.Skip:
	// ignore it; err names the check that decided
}
```

`ParseRecord`, `Verify`, `VerifyInto` and `Hash` work on byte slices and do not allocate, for `sha256d`, `scrypt`
and both `-aux` algorithms: the hot path of share validation. A relay admits a `kind:1723` event with
`snp01.AcceptEvent` (check 6).

## Exact arithmetic

Values never pass through a float. A Z-bit maps to its target and weight exactly; sums happen on weights, within
one algorithm, each note once; a reward splits by largest remainder with the smallest-`H` tie-break:

```go
t := snp01.NewTally(snp01.AlgSHA256D)
t.Add(&note1) // false, nil when the same (algorithm, H) is added again
t.Add(&note2)
z, _ := t.ZBit() // read-back, for display; compare amounts by t.Weight()

amounts, _ := snp01.Split(big.NewInt(1000), []snp01.Recipient{
	{Weight: aliceWeight, MinH: aliceMinH},
	{Weight: bobWeight, MinH: bobMinH},
}) // adds up to exactly 1000
```

## Conformance vectors

`testdata/vectors/` holds exactly the files of `snps/vectors/`, byte for byte. `snp01.json`, `snp02-merged.json`,
`snp03.json` and `snp09.json` are built in snps and copied here; the others are generated here and copied to snps
under these names: `snp03-nsp.json`, `snp04.json`, `snp05.json`, `snp06.json`, `snp08.json` and `snp08-asks.json`
from `testdata/vectors-p3` (`snp04-pricing`, `snp05-zaps`, `snp06-zap`, `snp08-reports`), `snp07.json` (`go run
./snp07/snp07test/gen`) and `types.json` (`types/testdata/vectors`). The protos under `snp03/proto`, `snp07/proto`
and `types/proto` are the source of snps `proto/`. Every package is tested against its file. With the `snps`
repository checked out next to this one:

```bash
scripts/check-vectors.sh            # fails when the copies differ from snps
scripts/check-vectors.sh --sync     # copy snps' files over and refresh the generated copies
go vet ./... && go test -race ./...
```

`internal/vectors` also fails a test when the copies differ from a sibling `../snps` checkout.

## Cross-SDK parity

[`scripts/parity`](scripts/parity/README.md) runs this SDK, [sharenotejs](https://github.com/soprinter/sharenotejs)
and [sharenotelib](https://github.com/soprinter/sharenotelib) over every vector file and over `extra.json` (cases
where the SDKs once read the spec differently) and fails on any difference. Each SDK has a small CLI printing the
canonical JSON of its outcomes — here `go run ./cmd/sharenote-vectors <file>`. With the three repositories side by
side (`sharenotejs` built, `sharenotelib` installed in its `.venv`):

```bash
scripts/parity/run.sh
```

## Development

- Go 1.26. Dependencies: `github.com/ohstr/nmilat` (events, filters, keys, NIP-17, NIP-44, NIP-59, NIP-98; never
  `github.com/nbd-wtf/go-nostr`, which `depguard` and `internal/deps` refuse), `github.com/decred/dcrd/dcrec/secp256k1/v4`
  (x-only keys), `golang.org/x/crypto`, `golang.org/x/net/idna` (SNP-09 origins, UTS #46), and gRPC / protobuf for
  `snp07`.
- `go run ./internal/uts46/gen IdnaMappingTable.txt > internal/uts46/idna2008.go` regenerates the NV8/XV8 ranges
  (from https://www.unicode.org/Public/18.0.0/idna/IdnaMappingTable.txt).
- `go generate ./snp07` regenerates the gRPC code (needs `protoc`, `protoc-gen-go`, `protoc-gen-go-grpc`).
- Benchmarks: `go test -run '^$' -bench . ./snp01 ./snp02 ./internal/pow`.
- Fuzzing: every parser has a `Fuzz…` target (`go test -fuzz FuzzParseRecord ./snp01`, …).

## License

See [LICENSE](LICENSE).
