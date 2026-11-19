# Cross-SDK parity

`run.sh` drives the three Sharenote SDKs over the same inputs and fails on any difference in what they compute:

| SDK | CLI |
|---|---|
| go-sharenote | `go run ./cmd/sharenote-vectors <file>` |
| sharenotejs | `node scripts/vectors-cli.mjs <file>` (needs `npm run build`) |
| sharenotelib | `python -m sharenotelib.vectors_cli <file>` |

Each CLI reads one JSON file — an `snps` vector file (`testdata/vectors/*.json`) or [`extra.json`](./extra.json) —
runs its own code on the inputs (never echoing an expected value) and prints one **canonical JSON** document of its
outcomes. `run.sh` compares the three byte for byte and prints a diff on a mismatch. It runs **every** file whatever
an earlier one gave: a CLI that exits non-zero on a file (no outcomes defined for it, a crash on an input) is reported
as `FAILED: <file> (<sdk>)` and counts as a mismatch of that file; the last line names every mismatched file. A CLI
never skips a vector file: each one defines outcomes for every file of `testdata/vectors` and `testdata/vectors-p3`.

## Differential fuzz of receipt reading

[`fuzz-receipts.sh`](./fuzz-receipts.sh) (P3F10-8, E-CROSS-31) runs the same three CLIs over random vector files that
[`genreceipts`](./genreceipts) writes: bolt11 strings (`bolt11` cases) — half good invoices at random amounts and
field layouts, half built from currencies, digits and multipliers at the grammar's edges, any field types and sizes,
bech32m checksums, upper case, cut or one-character-mutated strings, lengths at the 7089 cap — and signed zap
receipts carrying them (`zap_receipt` cases) with `lnurl`, `e`, `P`, `nonce` and signature-case edits. Each case's
`expect` is go-sharenote's reading, so a round's file is also a vector file. Any difference fails the round and keeps
its file; each round prints its seed:

```
scripts/parity/fuzz-receipts.sh                       # 5 rounds of 2000 cases, seeds from the time
SEED=1731000000 ROUNDS=1 N=2000 scripts/parity/fuzz-receipts.sh   # one round again
```

The P3 gate runs it with `run.sh`, with the same `JS_DIR`, `PY_DIR` and `PYTHON`.

## Running

The three repositories must be checked out side by side, with their dependencies installed:

```
soprinter/
  go-sharenote/     # this repository (or a worktree of it)
  sharenotejs/      # npm ci && npm run build
  sharenotelib/     # python -m venv .venv && .venv/bin/pip install -e . idna
```

```
scripts/parity/run.sh                 # JS_DIR and PY_DIR default to ../sharenotejs and ../sharenotelib
JS_DIR=… PY_DIR=… PYTHON=… scripts/parity/run.sh
```

The P3 gate (P3R6-COR-10) runs it over the integration worktrees, with a fresh JS build first (`run.sh` refuses a
`dist` older than any file of `src`):

```
set -o pipefail
S=/path/to/soprinter W=.claude/worktrees/p3-int
(cd $S/sharenotejs/$W && npm run build) &&
(cd $S/go-sharenote/$W && JS_DIR=$S/sharenotejs/$W PY_DIR=$S/sharenotelib/$W PYTHON=$S/sharenotelib/.venv/bin/python \
  scripts/parity/run.sh)           # the last line must read "parity: N files, go = js = py"
```

CI jobs check out the sibling repositories next to the one under test and run `scripts/parity/run.sh` from a
go-sharenote checkout (see each SDK's `.github/workflows/ci.yml`).

## Canonical JSON

UTF-8, object keys sorted, no whitespace (`separators=(",", ":")`), no ASCII escaping of non-ASCII text and no HTML
escaping, one trailing newline. Hex is lowercase. Integers that may exceed 2^53 (weights, targets as decimals,
amounts) are **decimal strings**; counts, check numbers, Z-bit parts, epochs and small amounts are JSON numbers as
noted. An absent value is `null`, never a missing key, unless noted.

## Outcomes per file

The top-level object has one key per section below.

### `snp01.json`

- `zbits`: per case, `{"zbit", "target", "weight"}` — the Z-bit parsed and re-formatted, its target as 64 hex
  digits, its weight as a decimal string.
- `readback`: per case, `{"zbit"}` read back from `target`.
- `adding`: per case, `{"weight", "zbit"}` — the exact sum of the notes' weights and its read-back.
- `records`: per case, `{"case", "verdict", "check", "H"}` — SNP-01 checks 1–5; `check` the deciding check number
  (`null` when ATTRIBUTED), `H` hex when ATTRIBUTED else `null`.
- `worked_example`: `{"verdict", "H"}`.
- `events`: per case, `{"case", "verdict", "check"}` — relay acceptance, checks 1–6.
- `split`: per case, `{"shares": [n…]}` — recipient *i* has the weight of `notes[i]` and smallest H the integer *i*.
- `one_algorithm`: per case, `{"case", "weight", "error"}` — the notes verified and added in order to one sum in
  the first note's algorithm: `weight` the exact sum (each proof once), or `null` with `error` `"mixed-algorithms"` for
  a note in another algorithm (`error` `null` otherwise).

### `snp02-merged.json`

- `vectors`: per vector, `{"algorithm", "verdict", "H", "zchain_hash", "slot", "aux_root", "rejects"}`; `rejects`
  per case `{"case", "verdict", "check"}` where `check` is the failing step of SNP-02 check 5 as text, `"5.1"`…`"5.4"`.
- `skip`: `{"verdict"}`.

### `snp03.json`

Each of `provider`, `nsp`, `pay` parsed and validated:

- `provider`: `{"valid", "address", "max", "g": [[alg, zbit]…], "price": [[amount, unit, alg, zbit]…]}`
- `nsp`: `{"valid", "address", "usable": [group id…]}` — the NSP announcement parsed (SNP-03 §NSP: `NspTerms`
  protojson) and the ids of the groups a v1 reader (the go-sharenote registry, no capability) uses, in content order;
  `address` and `usable` `null` when it is not valid.
- `pay`: `{"valid", "address", "pay": [[method, destination]…], "relays": […], "content"}` (a Pay has no `min`,
  N2SF-1: a `min` tag is ignored)
- `withdrawal`: per case, `{"case", "withdrawn", "expired", "live"}` — the announcement against the deletions a
  client holds at `now`: `withdrawn` by a deletion (SNP-03 §Withdrawal), `expired` when its valid `expiration` is at
  most `now`, `live` when neither and its `expiration`, if any, is valid.
- `expiration_edges`: per case, `{"case", "valid"}` — the announcement parsed by its kind.
- `provider_url`: per case, `{"case", "valid"}` — the announcement parsed by its kind (a provider with a `url` is not
  valid).
- `tag_edges`: per case, `{"case", "valid"}` — the announcement parsed by its kind (`max`, `horizon`, `price`, `fee`
  at their bounds; `g` and `price` twice for one algorithm; a Pay's `min` tag ignored).
- `versions`: per case, `{"case", "newest", "valid"}` — of the case's `events`, the newest version at `address` (the
  author's events of its kind whose first `d` is its `d` and whose id and signature check; greatest `created_at`,
  then lowest id): `newest` its id (`null` when there is none), `valid` whether it is a valid announcement (an
  invalid newest leaves the address without one; no older version is used).

### `snp04.json`

The file's offers predate the `pricing` tag (a `reward` without `["pricing", "pot"]`), which SNP-04 now refuses: the
outcome is `{"offer": {"valid": false, "rule"}}` and every other section `null` until snps regenerates the file.
The packages' tests read it migrated (each offer re-signed with the pricing tag, its notes re-mined); the current
rules are in `snp04-pricing.json`.

### `snp05.json`

The file's offer predates the `pricing` tag, so no receipt of it is well-formed: `{"offer_valid": false}` and every
section `null` (`receipts`, `cutoffs`, `malformed`, `equivocation`, `equivocation_pairs`). The destination-request
section belongs to a section SNP-05 no longer has and is not read.

### `snp06.json`

- `order`: `{"id", "valid", "cost", "unit"}` — the order rumor parsed (`id` its rumor id), validated against the
  `main` announcement's terms (parsed by the SNP-03 code), and its cost cap (`cost` a number).
- `decisions`: per case, `{"case", "action", "reason"}` — the provider's decision (services `main` and `free`, holding
  nothing, no bound on open orders) for the rumor at `now`: `drop`, `refuse`, `quote` or `take`; `reason` the refusal,
  else `null`.
- `provider_script`: per step, `{"case", "messages"}` — one order book (`max_open`, `quote_ttl`), the steps fed in
  order (an `order` step's price in msat is its `amount`); `messages` as the vectors write them: a quote
  `{"kind": 1725, "e", "amount", "expiration"}`, a status
  `{"kind": 1731, "e", "state", "notes"}` plus `"reason"` when failed; for an `expired` step, the ids of the orders
  whose quote expired unpaid, in arrival order.
- `quotes`: per case, `{"case", "pay", "reason"}` — the customer's quote check for the case's `order` under the
  case's announcement, the version that order names (terms of another version are an error, not an outcome);
  `reason` `null` when paid.

The file's quotes predate SNP-06's zap payment (each carries an invoice, an order step an `invoice`): `quotes`,
`provider_script` and `customer_script` are `null` until snps regenerates the file; the packages' tests read it
migrated. The current rules are in `snp06-zap.json`.
- `statuses`: per case, `{"case", "valid"}`.
- `status_merge`: per case, `{"case", "merged"}` — `earlier` and `later` parsed and merged (SNP-06 §Statuses, the
  status replacing an unsent one): `{"state", "reason", "from", "notes"}` (`reason` `null` unless failed), or `null`
  when they do not merge.
- `status_split`: per case, `{"case", "parts"}` — the status parsed and sent as rumors under `max_bytes` (`null`: no
  limit): per rumor `{"from", "part", "notes"}` (`part` `[i, n]`, `null` when unsplit; `notes` the number of notes),
  or `null` when one note alone does not fit.
- `customer_script`: per step, `{"case", "result"}` — one customer per order of `orders` (terms of `announcement`),
  sharing one received store: a quote `{"pay", "state"}` plus `"reason"` when not paid, `paid` `{"state"}`, a status
  `null` when dropped else `{"state", "checks"}` plus `"reason"` when failed — `checks` per listed note the failing
  delivery check, `null` when counted, `"filled"` past `count`.
- `delivered`: per note, `{"passes", "H"}`, one checker for the order.
- `rejected`: per case, `{"case", "check"}` — a fresh checker for the order with `count` 10 sharing the received
  store of `delivered`; `check` the failing delivery check, `null` when it passes (`"filled"` for a passing note
  after `count` passing ones, here and in `extra.json`).

### `snp07.json`

Generated here (`go run ./snp07/snp07test/gen`; source `snp07/snp07test`), copied to `snps/vectors` at the gate.
Each section is a list of `{"case", "input", "expect"}`; a CLI prints, per section, `[{"case", "outcome"}]` with
`outcome` computed from `input` alone, equal to `expect`. Bytes are lowercase hex, hashes in raw byte order, error
names the stable strings of `snp07test.ErrName` (`null` = no error); integers that may pass 2^53 are decimal
strings (`outputs`, `fee_of`, and every integer of `order_fit` and `credits` except `min_hours` — canonical: no sign,
no leading zero). Templates, terms, receipts, prepaid entries are in the JSON shapes of
`snp07/snp07test/json.go` and `run_access.go`; `submission` and `messages` are protobuf wire bytes of
`sharenote.snp07.v1` messages.

| Section | Function | Outcome |
|---|---|---|
| `job` | the job of `record` on `template`, its coinbase with `extranonce`, the header at `version`, `time`, `nonce` | `zchain_hash`, `aux_root`, `commitment`, `coinbase`, `merkle_root`, `header`, `pow`, `cleared` [{chain, block, height}], `note`, `note_valid`, `submission` (wire) |
| `checks` | client checks 1–7 of `template` under `terms` (tips per chain: `tip` and `known` blocks) | `check` (1–7 or `null`), `error`, `version` (the version taken as accepted) |
| `decode` | a Stream applying `messages` in order (each then checked under `terms` when given) | per message `error`, `reopen`, `template` (resolved) or `null`, `check` (error name) |
| `outputs` | SNP-07 §Outputs on `outputs` against `payout`, `fee`, `parent` | `error` |
| `fee_of` | ⌊V × ppm / 10⁶⌋ | `fee` |
| `tips` | the tip rule over `events`, then `ask` | `mineable` [bool], `reopen` (a tip unconfirmed ≥ 10 s at `at`) |
| `negotiation` | the reaction to an unknown value of `row` | `reaction` |
| `auth` | NIP-98 check of `event` over `request` bytes for `endpoint` + `method` at `now` (NSP started at `started`, `seen` ids accepted) | `key`, `code`, `why`, `payload` |
| `block_checks` | the NSP's block check (size, template, proof of work, parent, each aux) of `submission` for `template` | `code`, `signable`, `chains` [{chain, block, height, reason}] |
| `receipts` | canonical encoding, `VerifyReceipt` under `keys`, `ReceiptNames` against `submitted` | `canonical`, `digest`, `valid`, `names` |
| `reports` | `VerifyBlockReport` of the kind:1736 `event` under `keys` | `valid`, `claim` |
| `order_fit` | the order-fit rule | `kind`, `paid`, `hours`, `renew_from` |
| `credits` | the crediting rule, `steps` in order from `account` over `versions` and `auto_acceptable` pairs | per step `credited`, `seconds`, `uncredited_msat`, `error`, `held` {reason, msat, superseded_by, cap_seconds, listed, whole}, `account` |
| `adjust` | `VerifyAdjustment` of `event` over `body` | `error`, `adjust_id`, `credit_seq` |
| `adjust_check` | `CheckAdjustment` (versions ordered by `order`) | `verdict`, `body` (canonical) |
| `fold` | `IsFold(held, entry, now)`; hashubd's fold of `held` at `now` | `is_fold`, `folds_at_now`, `announcement` |
| `digest` | `EntryHash` of each entry, their sum, then one removed | `entries` [{prepaid (canonical), hash}], `digest`, `after_remove` |
| `zap` | access zap request tags; `AccessZapTarget` of `read` (or the built tags) | `tags`, `e`, `group`, `error` |
| `refusals` | class, gRPC code, v1 downgrade, status round trip | `class`, `grpc`, `downgrade`, `round_trip` |

### `snp08.json`

- `steps`: per step, `{"case", "statuses": [status…]}` — a rig built from `rig`, the steps fed in order. A status has
  the keys `d`, `e`, `state` and only those of `g`, `z`, `queue` (number), `progress` (`[notes, zbit]`), `rate`
  (string), `reason` that it carries. A `mined` step is one note of that weight; a weight below 1z00's is no note
  and changes nothing. Once an ask has notes, every status for it carries `progress`. A `forget` step forgets every
  ended ask whose expiration has come (expiration ≤ `now`) and has no statuses.
- `ask_edges`: per case, `{"case", "valid"}` — the ask rumor parsed (well-formed, or `invalid-tag`).
- `report_requests`: per case, `{"case", "answer"}` — `valid`, `invalid` or `expired` at the case's `now`.
- `reports`: per case, `{"case", "valid"}` — the report parsed.
- `queue_bounds`: per case, `{"case", "steps"}` — a fresh rig from the case's `rig` (`max_queue` `null`: no bound),
  its steps as `steps` above.

### `snp09.json`

- `price`: `{"valid", "header", "prices": [[g, z]…], "epoch", "until", "period", "max", "size", "keyed", "session"}`
  — the header parsed (defaults applied: `size` 256, `keyed` false, `session` 0) and `header` re-serialized.
- `price_edges`: per case, `{"case", "valid"}` — each header at the edges of the number rules parsed.
- `schedule_edges`: per case, `{"case", "valid", "until"}` for a case with an `epoch` — whether the schedule is valid,
  and when that epoch ends, `null` when it cannot be advertised — or `{"case", "valid", "advertised"}` for a case with
  `now` — a fresh epoch state, recovered from `recover` first when given, then its window at `now`: `{"epoch",
  "until", "accepting"}`, `null` when there is none to advertise (an invalid schedule, a refused recovery, an epoch
  of 2^32 or more, an `until` above 2^53 − 1).
- `binding`: hex of the binding for `binding.origin` and `binding.epoch`.
- `origin`: the origin of `origin + "/v1/call?x=1"`.
- `payments`: per case, `{"case", "status", "error", "check"}` — run in order against one spent-set, with `size` and
  `now_epoch` as given; `status` 200 or 402, `error` the `Sharenote-Error` value or `null`, `check` the check (1–10)
  that answered or `null`.
- `keyed`: per call, `{"case", "status", "error", "check"}` — one verifier for the file's `origin` with the keyed
  price, its own spent-set, the calls in order (notes, `auth` as `Sharenote-Auth`, `target`, `method`, `body`, `now`).
- `sessions`: per call, `{"case", "status", "error", "issued", "covered"}` — one service with the session price, its
  own spent-set and session store; a call sends the token issued by call `token_from`, or `token`, or none.
- `no_price`: `{"status", "mcp", "calls"}` — `status` the HTTP status of a service with no price (503) and `mcp` the
  JSON-RPC error the SDK builds for it; `calls`, per case `{"case", "status", "price_header"}`, run in order on one
  epoch state (`e0`, `period`) and one spent-set: 503 once no epoch can be advertised, paid or not, else the price
  (`g`, `z`, `max`) for that window through the service checks; `price_header` the header of a 402, else `null`.
- `mcp_errors`: per case, `{"case", "no_price", "price_header", "error"}` — the JSON-RPC error read from its text
  (`json`): `no_price` when it is the 503 of a service with no price; for a 402 with a usable price,
  `price_header` its offer re-serialized and `error` its `data.error` (else both `null`). Numbers, `code` included,
  count only as JSON integers in digits, through the header's number rule as written.

### `types.json`

`sharenote.types.v1` (SNP-03 §Shared types), computed against the SDK's built-in registry. Per section, in input
order:

- `chain_ids`: `{"id", "valid"}`.
- `addresses`: `{"chain", "address", "script", "error"}` — the payout script as hex, or `null` with the error class.
- `payout_scripts`: `{"chain", "script", "address", "error"}` — the address of an accepted script, or `null`.
- `amounts`: `{"error"}` — `null` for a valid `Amount`.
- `amount_ops`: `{"op", "result", "remainder", "cmp", "error"}` — amounts as `{"unit", "chain", "value"}` (`unit`
  the enum number), `null` where the op gives none (`remainder` only for `floor_sat`, `cmp` only for `cmp`).
- `groups`: `{"aux_height", "version_mask", "error"}`.
- `registry`: the SDK's **own** built-in registry, every record in registration order, as the protojson of its
  `Chain` message (proto field names, enum value names, unpopulated fields left out, 64-bit numbers as decimal
  strings) — never read from the file, so a chain copied wrongly into one SDK differs here.

An error class is the name of the refusal in `types.json`'s `error` (`address`, `address_type`, `marker_payload`,
`payout_script`, `amount`, `amount_mixed`, `amount_range`, `chain_id`, `unknown_chain`, `group_role`, `parent_gate`,
`group_duplicate`, `group_network`, `group_algorithm`, `chain_id_alias`, `aux_separation`); an error outside the list
fails the run.

### `descriptors.json`

- `files`: the SDK's **own** descriptors of `sharenote.types.v1`, `sharenote.snp03.v1` and `sharenote.snp07.v1`, in
  the file's layout (per file `path`, `package`, `messages` with `fields` — `name`, `number`, `label`
  `singular`/`optional`/`repeated`, `type` a scalar's proto name or a full name, `oneof` or `null` —, `enums` with
  `values` `[name, number]`, `services` with `methods`), never read from the file: a JS or Python table that drifts
  from the protos differs here.

### `extra.json`

`{"cases": [{"case", "kind", …inputs}]}`; the output is `{"cases": [{"case", "kind", …outcome}]}` in input order:

| `kind` | inputs | outcome |
|---|---|---|
| `record` | `hex` | `verdict`, `check` (SNP-01 checks 1–5) |
| `readback` | `target` (64 hex) | `zbit` read back, `null` when out of range (above 247z, or a target above 2^255 or 0) |
| `note_event` | `event` | `verdict`, `check` (relay acceptance) |
| `origin` | `url` | `origin` (`null` when the URL is not payable: SNP-09, RFC 3986, https with a domain-name host) |
| `price` | `header` (a list of header lines) | `valid`, and when valid `prices`, `epoch`, `until`, `period`, `max`, `size`, `keyed`, `session`, `header` — the offer re-serialized (`size` only when not 256), `mcp` — the MCP `data.prices` array the SDK builds for that offer |
| `provider`, `pay` | `event` | `valid` |
| `nsp` | `event` | `valid`, `address`, `usable` — as `nsp` of `snp03.json` |
| `offer` | `event` | `valid` — an SNP-04 offer |
| `receipt` | `receipt`, `offer` | `malformed` — the receipt parsed against the offer |
| `ask` | `rumor` | `valid` — an SNP-08 ask, well-formed |
| `report` | `rumor` | `valid` — an SNP-08 report |
| `caller_proof` | `notes` (record hex), `auth`, `origin`, `target`, `method`, `body` (hex or `null`), `now` | `ok` — the notes share one identity and `auth` is a valid `Sharenote-Auth` of it for the call (SNP-09 §Caller proof) |
| `withdrawal` | `announcement`, `deletions`, `now` | `withdrawn`, `expired`, `live` — as `withdrawal` of `snp03.json` |
| `deletion` | `event` | `valid` — a validly signed `kind:5`; `addresses` — the announcement addresses of its own key its `a` tags name, deduplicated, in order (`null` when not valid) |
| `counts_for_reward` | `closes` (or `null`), `first_seen`, `published` | `counts` |
| `delivery` | `orders` (SNP-06 order rumors), `deliveries`: [{`order`: index into `orders`, `record`: hex}] — one checker per order, one received store for all | `checks`: per delivery the failing delivery check (1–4) or `null` |
| `order_decision` | `rumor`, `announcement` (a provider's; its `d` the one service), `now` | `action`, `reason` — as `decisions` of `snp06.json` |
| `order_quote` | `quote`, `order`, `announcement`, `now`, `margin`, `paid_before` | `pay`, `reason` — as `quotes` of `snp06.json` |
| `order_status` | `rumor` | `valid` — an SNP-06 status |
| `status` | `rumor` | `valid` — an SNP-08 status |
| `report_request` | `rumor` | `valid` — well-formed (a request received expired is still well-formed) |
| `rig` | `rig` (as in snp08.json), `steps` (as in snp08.json; an input `kind` may also be `progress`: the running ask's progress status, none when nothing runs) | `steps`: per step `{"case", "statuses"}` |
| `block_zbit` | `bits` (compact, a number), `zbit` | `max` — the largest Z-bit whose target is at least the parent target of `bits`, `clamped` — `zbit` clamped to it (SNP-07 §Blocks); each `null` when no Z-bit reaches the target |
| `versions` | `address`, `events` | `newest`, `valid` — as `versions` of `snp03.json` |
| `time_roll` | `template_time`, `time` | `in_range` — whether `time` lies in the rolling range, `template_time` to `template_time` + 600 |
| `epochs` | `e0`, `period`, `steps`: each `{"now"}` (Unix seconds) or `{"recover": h}` | `valid` — the schedule; `steps` (none when invalid): per step, fed in order to one fresh epoch state, `{"ok", "highest"}` for a recovery — whether it was taken (a floor `h + 2` that cannot be advertised is refused, the floor unchanged) — or `{"advertised", "highest"}` for the window at `now`: `{"epoch", "until", "accepting"}`, `null` when there is none to advertise (nothing changes); `highest` the highest epoch issued after the step |
| `unpaid` | `price_header`, `origin` | `status`, `error` — a call with no `Sharenote` notes |
| `mcp_error` | `json` (a JSON-RPC error as text) | `no_price`, `price_header`, `error` — as `mcp_errors` of `snp09.json` |

## The P3 files (`testdata/vectors-p3/`)

`snp01-events.json`, `snp03-nsp.json`, `snp04-pricing.json`, `snp05-zaps.json`, `snp06-zap.json`, `snp08-reports.json` and `snp08-asks.json` are the generator's outputs that snps
ships under its own names. go-sharenote generates them (`go run ./internal/vectors/p3gen
testdata/vectors-p3`), each expected outcome written by hand from the spec, and snps ships them as its own vector
files (INT-2: `scripts/check-vectors.sh` lists which snps file each one becomes; copy them to snps, never the other
way). They also
carry the cases of the pre-P3 snps files for SNP-04, SNP-05 and SNP-06 (frozen in `internal/vectors/legacy`), ported
to the current rules: offers re-signed with `["pricing", "pot"]`, their notes re-mined, receipts re-signed, invoices
read as amounts; each expected outcome is the legacy file's (quote cases refused for the invoice itself are dropped).
`snp08-reports.json` likewise ports the pre-P3 SNP-08 reports (frozen in `internal/vectors/legacy/snp08.json`): the
`mining` tag becomes `state` and `work` (`ask`/`usual` → `mining` and that work, `standby` → `standby` and `usual`;
any other value → `work` of that value, now an unknown value skipped, so that case turns valid).
`snp08-asks.json` holds the ask side of SNP-08 (decision INT-2): the rig script, the queue and expiration bounds, the
ask edges and the report requests that snps kept in a `snp08-asks.json` of its own layout, which no CLI read. Its
inputs and expected outcomes are those cases unchanged (read from the frozen `internal/vectors/legacy/snp08.json`,
the same cases), not re-derived; each script is one `rig` case, since its steps share one rig.
The CLI reads any file in this layout by its content, whatever its name (snps ships them as its `snpNN.json`). Each file
is `{"snp", "about", "cases": [{"case", "kind", …inputs, "expect": {…}}]}`; the output is
`{"cases": [{"case", "kind", …outcome}]}` in input order, each outcome holding exactly the keys of its `expect`.
Hashes, ids and keys are lowercase hex; amounts, weights and units decimal strings. Every parser refuses an event
or rumor whose `created_at` is above 2^53 − 1 (JS-1): an offer's `rule` and a zap request's `error` name it
`created-at-range`; any other kind reads it as not valid.

| `kind` | inputs | outcome |
|---|---|---|
| `event_id` | `event_json` (an event as JSON text, read by the SDK's own JSON parser) | `id` (the NIP-01 id the SDK computes), `serialized` (its serialization, SNP-01 §Event ids: controls without a short escape as `\u00XX`, all else verbatim, an unpaired surrogate as U+FFFD), `valid` (id and signature verify; never an exception) |
| `nsp` | `event` | `valid`, `usable` — the group ids a v1 reader (the go-sharenote registry, no capability) uses, in order; `null` when not valid |
| `nsp_group` | `event`, `group` | `usable`, `aux` (the aux chains offered, in the group's order), `endpoints` (the urls a client may try, in order); `aux` and `endpoints` `null` when unusable |
| `auto_accept` | `old`, `new` (NSP events), `group` | `auto_acceptable` — SNP-03 §Auto-accept |
| `group_newest` | `versions`, `group` | `newest` — the id of the newest version containing the group (created_at, then the lower id), `null` when none |
| `group_id` | `versions`, `index`, `group` | `taken` — the group id of `versions[index]` held by another address of its author (the oldest version holding it wins) |
| `provider_payment` | `event` | `valid`, `zap` — the Lightning address of the first `payment` entry of a known case, `null` when none |
| `pay` | `event` | `valid`, `lightning` — the first lightning destination, `null` when none |
| `offer` | `event` | `valid`, `rule` (the first broken, `null` when valid), `pays` (a known pricing case and method), `per_note` |
| `period_of` | `offer`, `at` | `period`, `start`, `end` — the per_note period holding `at`, `null` each when none |
| `part_amounts` | `rate`, `cap`, `z`, `cap_applied` (units), `notes` (`identity`, `zbit`, in list order) | `paid` per note in units of 1/W(z), `spent`, `amounts` — `[identity, amount]` per identity in order of its first note |
| `ln_guest` | `rate`, `z`, `carry` (units), `shares` (Z-bits) | `pay`, `rest` (units carried) |
| `username` | `input` | `error` (`bad-username` or `null`), `identity` (`key`, `nip05`, `ln`, `rig`), `key`, `name`, `worker` |
| `options` | `password`, `known` | `error` (`bad-option` or `null`), `options` — `[key, value, critical]` of the known keys, in order |
| `canonical` | `event` | `serialization` (the canonical zap-request JSON), `description_hash`; both `null` when it has none |
| `zap_request` | `event` | `valid`, `error` — as a payee counts it |
| `check_invoice` | `zap_request`, `server` (`min_sendable`, `max_sendable`, `allows_nostr`, `nostr_pubkey`), `invoice` (`amount` or `null`, `description_hash`, `network`, `payment_hash`), `network`, `tried` (the payment hashes the payer already paid or tried, P3F9-2) | `pay`, `error` — `server` and `invoice` are harness inputs (what the LNURL server and the decoded invoice said): their numbers are canonical decimals and `description_hash` 64 lowercase hex, else every CLI fails the file (P3 R1 PAR-06) |
| `zap_receipt` | `receipt` (a `kind:9735` event) | `paid` — the payment as a `judge_payouts` `zaps` entry, or `null` — and `error` — `null`, or `receipt-invalid` (P3F9-1, P3F10: `snp05.ReadZapReceipt`; no `lnurl` tag, the bolt11 by the grammar) |
| `bolt11` | `bolt11` (a string) | `amount_msat` — the decimal msat, `null` without an amount — and `payment_hash` — 64 lowercase hex; both `null` when it does not read (P3F10-2: `snp05.ReadBolt11`, SNP-05 §Settling, Reading the `bolt11`) |
| `part` | `offer`, `receipt` | `malformed` |
| `audit_period` | `offer`, `parts`, `found` (`record`, `created_at`, `minted`) | `findings` — per part, in part order, the finding kinds sorted (`["consistent"]` when none) |
| `equivocation` | `offer`, `pair` | `equivocates` |
| `plan_settles` | `owed` (`receipt`, `period`, oldest first, the final unpaid periods owing something — a run spans a gap of periods that are final (not in `not_final`), owe 0 and are unpaid, N2SF-27; a period owing 0 may be listed; the msat is the ledger's, P3F9-4), `sent` (the issuer's own wallet payments, P3F8-1: `id`, `created_at`, `signer`, `p`, `amount`, `tags` of the zap request, `payment_hash`, `state` — `settled`, `pending`, `failed`; N2SF-29: the issuer never judges its own payments — every period and pot a settled or pending one names, each `settles` tag in form on its own, is kept out; N2SF-32: a payment naming a receipt the ledger lacks, or whose tags in form do not add up to its `amount`, refuses the plan `books-behind`; N2SF-34: so does an issuer-signed one whose `payee` tag the books cannot read — none, two, `payee2`, upper case, `LN:`, a mis-cased address), `min_sendable` and `max_sendable` (the payee server's bounds, each a canonical decimal of any length or absent — `min_sendable` absent is 1 msat, `max_sendable` absent holds everything; P3R14-MON-01, N2SF-1/4), and the ledger as `judge_payouts` | `tags` — the settles tags (`[]` when nothing is open: no error, P3F9-5), `rest` — the periods left for a later zap, `held` — the periods over the bound on their own, or every period owing something when the server takes no zap (SNP-08 `no-pay-address`, N2SF-21), `carried` — every other unsent period owing something, each below `min_sendable` (SNP-08 `below-min`, N2SF-10, N2SF-21); or only `error`, the first that applies: `sent` when the books are not a wallet's (a hash twice or not hex, an unknown state, an empty `signer`, N2SF-34), `books-behind` with `receipts` (the ids the ledger lacks) and `payments` (the payment hashes read short or with an unreadable payee), each ascending, when the books cannot be read (N2SF-32), `settles` when the due list is not the ledger's (a due receipt not a held final part of one offer, not ascending, a pot owing no msat, the pot beside periods) |
| `plan_ln_periods` | `ln_due` (`[offer, start]`, start as a string, ascending: one ended period each, its end and msat `ln_owed`'s, P3R10-MON-02, N2SF-25; the periods owing something — a run spans a gap `ln_owed` answers as owing 0 and no payment names, N2SF-27; every period a settled or pending issuer zap for the guest names — each `period` tag in form on its own (64-hex offer, start below end, positive msat) — stays paid whatever its tags would be judged now, N2SF-24, N2SF-29), `sent` (as above), `issuer`, `guest`, `ln_owed`, `min_sendable`, `max_sendable` (as above) | `periods` — the period tags, planned as `plan_settles` (past 24 owing something, a contiguous run folded into one range `[offer, first start, last end, sum]`, N2SF-11; a period owing 0 only inside a range) (`[offer, start, end, msat]`, start and end numbers), `rest`, `held` and `carried` as `plan_settles`'s; all `[]` when nothing is open; or only `error` (`sent`; `books-behind` with `receipts` `[]` and `payments` when a payment's period tags in form do not add up to its amount, N2SF-32; `settles`) when the input is refused |
| `judge_payouts` | `zaps` (`id`, `created_at`, `signer`, `p`, `amount`, `tags`, `payment_hash`, `receipt_id`, `receipt_pubkey`, `receipt_created_at`, in any order), `issuer`, `payee`, `receipts` (id → `offer`, `pot`, `period`, `final`), `period_owed`, `pot_owed`, `not_final`, `server_keys` (the payee's LNURL-pay server keys, P3F9-1) | `verdicts` — one per payment: those whose receipt `created_at` is at most 2^53 − 1 in the payment order (`receipt_created_at`, then `receipt_id`; P3F7-4), then the others by `receipt_id` (P3F8-2): `id`, `receipt_id`, `receipt` (`null`, or why the receipt does not count: `created-at-range`, `payment-hash`, `receipt-signer` — not one of `server_keys` (P3F10-4: `p` is never judged) —, `receipt-duplicate` — not the first of its `payment_hash`), `ok`, `spans` (`[pot, from, to]`, single tags first), `refused` (`[index, reason]`), `paid_msat`; `paid_msat` — their sum |
| `judge_ln_payouts` | `zaps` (as above), `issuer`, `guest`, `ln_owed` (`[offer, start, end, msat]`: the ledger's ENDED periods, consecutive; a tag is resolved over them in one step, an end past the last one `unknown`, N2SF-17), `server_keys` | `verdicts` — as above with `periods` (`[offer, start, end, msat]`) for `spans`; `paid_msat` |
| `quote` | `order`, `quote`, `announcement`, `now`, `margin`, `paid_before` | `pay`, `reason` |
| `where_to_pay` | `announcement`, `pay` (or `null`) | `address`, `relays` — `null` each when nowhere; a `pay` that is not a valid Pay announcement is none, never a CLI failure (P3R14-PAR-L04) |
| `answer` | `offer`, `record`, `via_event` (or `null`) | `answers`, `fails` — the first failing answer check in the spec's words, `null` when it answers |
| `contributions` | `offer`, `records` (a duplicate counted once) | `workers` — `[identity, weight, zbit, count]` sorted by identity; `split` — `[identity, amount]` of the reward |
| `receipt` | `offer`, `receipt` | `malformed` — a pot receipt (or any receipt) parsed against the offer |
| `pot_audit` | `offer`, `receipt`, `found` (`record`, `shown` or `null`) | `cutoff`, `findings` — the receipt's cutoff and its audit's finding kinds sorted (`["consistent"]` when none) |
| `pot_pair` | `offer`, `pair`, `found` | `equivocates`, `cutoff` (the latest of the two), `findings` — each receipt audited at that cutoff |
| `pot_equivocation` | `offer`, `pair`, `found` | `equivocates`, `second_alone` — the second receipt audited alone at its own cutoff |
| `cost` | `order`, `announcement` | `cost` (decimal), `unit` — the order's cost cap, `null` each when unpriced |
| `order_decision` | `rumor`, `announcements` (one service per `d`, one author), `now` | `action` (`drop`, `refuse`, `quote`, `take`), `reason` — holding nothing, no bound on open orders |
| `status` | `rumor` | `valid` |
| `status_merge` | `earlier`, `later` | `merged` — `{state, reason, from, notes}` or `null` |
| `status_split` | `rumor`, `max_bytes` (or `null`) | `parts` — per rumor `{from, part, notes}`, `null` when one note does not fit |
| `provider_script` | `announcements`, `max_open`, `quote_ttl`, `steps` (`case`, `input` as in `snp06.json`; an `order` step's price is its `amount`) | `messages` — per step, as `provider_script` of `snp06.json` (a quote `{kind, e, amount, expiration}`; an `expired` step the order ids) |
| `customer_script` | `announcement`, `orders` (name → rumor), `margin`, `steps` (`case`, `order`, `input`) | `results` — per step, as `customer_script` of `snp06.json` |
| `delivery` | `orders`, `count` (per order a count override or `null`), `deliveries` (`order` index, `record`) — one checker per order, one received store | `checks` — per delivery the failing check (1–4), `"filled"`, or `null` |
| `payment_script` | `announcement`, `order`, `price`, `now`, `steps` (`zap_request`, `amount` the wallet settled, `settled_at`, `now`) | `outcomes` — `[outcome, state]` per step (`none`, `taken`, `late`, `second`, `amount`, `unknown`; the status state sent or `null`), `held`, `paid` |
| `report` | `rumor`, `scope` (`owner` or `guest`: who reads it) | `valid`, `state`, `work` (`null` when absent or an unknown value), `workers` (names in order), `balances` (`[offer, unit, chain, earned, paid, unpaid, [flags]]`), `found` (`[chain, hash, state]`), `skipped` (names of the tags skipped as unknown, in order); all but `valid` `null` when not valid |
| `report_request` | `rumor`, `now` | `answer` — `valid`, `invalid` or `expired` |
| `ask` | `rumor` | `valid` — an SNP-08 ask, well-formed (else `invalid-tag`) |
| `rig` | `rig` (`owners` key → rank, `algorithms`, `default_z`, `max_queue`, `max_ahead`; `null` or absent: no bound), `steps` (`case`, `input` as in `snp08.json`: `kind` `ask` with `rumor`, `tick`, `mined` with `weight`, `stop` with `owner` and `d`, `forget`, `progress`, each at `now`) | `steps` — per step `{case, statuses}`, one fresh rig fed the steps in order; a status as in `snp08.json` |
| `authorize` | `rumor`, `owners`, `guests` (keys with a live connection) | `from` — `owner`, `guest` or `null` (dropped) |
| `interval` | `every`, `scope`, `own` (the rig's own interval for guests) | `interval` |
| `subscriptions` | `guest_every`, `steps` (`{op: "add", rumor, scope, now}` or `{op: "due", now, last_seen}` — a key's last live connection, absent = never) | `results` — per step, `add` whether it is answered now, `due` the keys answered (sorted) |
| `rig_report` | `rig` (`state`, `since`, `work`, `ask_owner`, `ask_d`, `queue`, `workers` — `identity`, `name`, `algorithm`, `rate`, `last_share`, optional `since`, `shares` `[accepted, rejected, stale]`, `reject` `[[reason, count]]`, `diff` —, `balances` by identity as the balance tag's elements after its name, `found` — `identities`, `chain`, `hash`, `state`), `requester`, `scope`, `e` | `tags` — the one report rumor's tags in SNP-08 order: `e`, `state`, `work`, `d`, `queue`, `rate`… (by algorithm), `workers`, `balance`…, each worker's `worker`, `since`, `shares`, `reject`…, `diff`, then `found`… |
| `report_split` | as `rig_report`, plus `max_bytes` (0: no limit) | `error` — `report-item-size` when one worker or block fits in no part alone (any position), else `null`; `parts` — per rumor, the worker names and found hashes it holds, in order (`null` on error); rumors built from `requester` at `created_at` 0, sized as unsigned rumors |
| `found` | `event` (kind 1732, signed) | `valid`, `error` — `created-at-range`, `auxpow-size` (a proof over 65 535 bytes, refused before decoding), `malformed`, `signature`, `chain`, `hash`, `work`, `auxpow`, or `null`; checked against the go-sharenote registry |
