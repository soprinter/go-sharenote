# Cross-SDK parity

`run.sh` drives the three Sharenote SDKs over the same inputs and fails on any difference in what they compute:

| SDK | CLI |
|---|---|
| go-sharenote | `go run ./cmd/sharenote-vectors <file>` |
| sharenotejs | `node scripts/vectors-cli.mjs <file>` (needs `npm run build`) |
| sharenotelib | `python -m sharenotelib.vectors_cli <file>` |

Each CLI reads one JSON file — an `snps` vector file (`testdata/vectors/*.json`) or [`extra.json`](./extra.json) —
runs its own code on the inputs (never echoing an expected value) and prints one **canonical JSON** document of its
outcomes. `run.sh` compares the three byte for byte and prints a diff on a mismatch.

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

Each of `provider`, `nsp`, `pay`, `pay_lightning` parsed and validated:

- `provider`: `{"valid", "address", "max", "g": [[alg, zbit]…], "price": [[amount, unit, alg, zbit]…]}`
- `nsp`: `{"valid", "address", "chains": […], "g": […], "url", "fee"}` (`fee` a number, `null` when absent)
- `pay`, `pay_lightning`: `{"valid", "address", "d", "pay": [[method, destination]…], "min": [amount, unit] | null,
  "relays": […], "content"}`
- `withdrawal`: per case, `{"case", "withdrawn", "expired", "live"}` — the announcement against the deletions a
  client holds at `now`: `withdrawn` by a deletion (SNP-03 §Withdrawal), `expired` when its valid `expiration` is at
  most `now`, `live` when neither and its `expiration`, if any, is valid.
- `expiration_edges`: per case, `{"case", "valid"}` — the announcement parsed by its kind.
- `provider_url`: per case, `{"case", "valid"}` — the announcement parsed by its kind (a provider with a `url` is not
  valid).
- `tag_edges`: per case, `{"case", "valid"}` — the announcement parsed by its kind (`max`, `horizon`, `price`, `fee`,
  `min` at their bounds; `g` and `price` twice for one algorithm).
- `versions`: per case, `{"case", "newest", "valid"}` — of the case's `events`, the newest version at `address` (the
  author's events of its kind whose first `d` is its `d` and whose id and signature check; greatest `created_at`,
  then lowest id): `newest` its id (`null` when there is none), `valid` whether it is a valid announcement (an
  invalid newest leaves the address without one; no older version is used).
- `min_payments`: per case, `{"case", "due"}` — the Pay announcement parsed, and what a payer does with `payment`
  (`[amount, unit]`): `pay`, `carry` (below `min`) or `none` (a `min` in a unit it cannot compare: only the same
  unit, or `sat` against `msat`).

### `snp04.json`

- `offer`: `{"valid", "mode", "algorithm", "z", "reward": [amount, unit] | null}`; `mode` is `offer`, `target` or
  `via`.
- `invalid_offers`: per case, `{"case", "rule"}` — the first rule broken, in the spec's words (the vector's `rule`).
- `offer_edges`: per case, `{"case", "valid"}` — the offer parsed (`closes` at most 2^53 − 1, `reward` unbounded).
- `notes`: per case, `{"worker", "answers", "H"}`.
- `not_answering`: per case, `{"case", "answers", "fails"}` — `fails` the answer check, in the spec's words.
- `duplicate`: `{"counted"}` — whether adding it after `notes` counts it again.
- `contributions`: `{<identity hex>: {"weight", "zbit", "count"}}` over `notes` and `duplicate`.
- `split`: `{<identity hex>: amount}` (amount a number).
- `on_target`: `{"mode", "answering": [{"answers"}…]}`.
- `via_events`: `{"mode", "answering": [{"answers"}…], "not_answering": [{"case", "answers", "fails"}…]}`.

### `snp05.json`

- `receipts`: per case, `{"case", "findings": [kind…]}` — the audit's finding kinds, sorted, deduplicated
  (`["consistent"]` when none), each relay note shown at its `relay_shown_at`.
- `cutoffs`: per case, `{"case", "cutoff", "findings": [kind…]}` — the receipt's cutoff (a number) and the audit's
  finding kinds with each relay note shown at the case's `shown_at` (`null`: unknown).
- `malformed`: per case, `{"case", "malformed"}` — the receipt parsed against the case's `offer`, else the file's.
- `equivocation`: `{"equivocated", "second_receipt_alone": [kind…]}`.
- `equivocation_pairs`: per case, `{"case", "equivocation", "cutoff", "findings": [[kind…], [kind…]]}` — whether the
  two receipts equivocate (`reward`, `pay` or `n` differ as sets, or their cutoffs differ), the latest of their
  cutoffs (a number), and each receipt's finding kinds audited against it, each relay note shown at the case's
  `shown_at`.
- `destination_request`: `{"owed_msat", "invoices": [{"case", "pay"}…]}` — `owed_msat` a number from the parsed
  request (its id computed first); `pay` when the HRP is on `lnbc` and for exactly the amount owed.

### `snp06.json`

- `order`: `{"id", "valid", "cost", "unit"}` — the order rumor parsed (`id` its rumor id), validated against the
  `main` announcement's terms (parsed by the SNP-03 code), and its cost cap (`cost` a number).
- `decisions`: per case, `{"case", "action", "reason"}` — the provider's decision (services `main` and `free`, holding
  nothing, no bound on open orders) for the rumor at `now`: `drop`, `refuse`, `quote` or `take`; `reason` the refusal,
  else `null`.
- `provider_script`: per step, `{"case", "messages"}` — one order book (`max_open`, `quote_ttl`), the steps fed in
  order; `messages` as the vectors write them: a quote `{"kind": 1725, "e", "invoice", "expiration"}`, a status
  `{"kind": 1731, "e", "state", "notes"}` plus `"reason"` when failed; for an `expired` step, the ids of the orders
  whose quote expired unpaid, in arrival order.
- `provider_invoices`: per case, `{"case", "expiry", "ok"}` — the invoice's own expiry (BOLT11 timestamp plus its
  first `x`, 3600 without one; `null` when not in form) and whether a provider may quote with it at `now` (expiry at
  most `now + quote_ttl`).
- `quotes`: per case, `{"case", "pay", "reason"}` — the customer's quote check for the case's `order` under the
  case's announcement, the version that order names (terms of another version are an error, not an outcome);
  `reason` `null` when paid.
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

### `extra.json`

`{"cases": [{"case", "kind", …inputs}]}`; the output is `{"cases": [{"case", "kind", …outcome}]}` in input order:

| `kind` | inputs | outcome |
|---|---|---|
| `record` | `hex` | `verdict`, `check` (SNP-01 checks 1–5) |
| `readback` | `target` (64 hex) | `zbit` read back, `null` when out of range (above 247z, or a target above 2^255 or 0) |
| `note_event` | `event` | `verdict`, `check` (relay acceptance) |
| `origin` | `url` | `origin` (`null` when the URL is not payable: SNP-09, RFC 3986, https with a domain-name host) |
| `price` | `header` (a list of header lines) | `valid`, and when valid `prices`, `epoch`, `until`, `period`, `max`, `size`, `keyed`, `session`, `header` — the offer re-serialized (`size` only when not 256), `mcp` — the MCP `data.prices` array the SDK builds for that offer |
| `provider`, `nsp`, `pay` | `event` | `valid` |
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
| `order_quote` | `quote`, `order`, `announcement`, `now`, `network`, `margin`, `paid_before` | `pay`, `reason` — as `quotes` of `snp06.json` |
| `order_status` | `rumor` | `valid` — an SNP-06 status |
| `status` | `rumor` | `valid` — an SNP-08 status |
| `report_request` | `rumor` | `valid` — well-formed (a request received expired is still well-formed) |
| `rig` | `rig` (as in snp08.json), `steps` (as in snp08.json; an input `kind` may also be `progress`: the running ask's progress status, none when nothing runs) | `steps`: per step `{"case", "statuses"}` |
| `invoice` | `hrp`, `network`, `owed_msat` | `pay` |
| `block_zbit` | `bits` (compact, a number), `zbit` | `max` — the largest Z-bit whose target is at least the parent target of `bits`, `clamped` — `zbit` clamped to it (SNP-07 §Blocks); each `null` when no Z-bit reaches the target |
| `versions` | `address`, `events` | `newest`, `valid` — as `versions` of `snp03.json` |
| `min_due` | `announcement` (a Pay), `payment` (`[amount, unit]`) | `due` — as `min_payments` of `snp03.json` |
| `time_roll` | `template_time`, `time` | `in_range` — whether `time` lies in the rolling range, `template_time` to `template_time` + 600 |
| `epochs` | `e0`, `period`, `steps`: each `{"now"}` (Unix seconds) or `{"recover": h}` | `valid` — the schedule; `steps` (none when invalid): per step, fed in order to one fresh epoch state, `{"ok", "highest"}` for a recovery — whether it was taken (a floor `h + 2` that cannot be advertised is refused, the floor unchanged) — or `{"advertised", "highest"}` for the window at `now`: `{"epoch", "until", "accepting"}`, `null` when there is none to advertise (nothing changes); `highest` the highest epoch issued after the step |
| `unpaid` | `price_header`, `origin` | `status`, `error` — a call with no `Sharenote` notes |
| `mcp_error` | `json` (a JSON-RPC error as text) | `no_price`, `price_header`, `error` — as `mcp_errors` of `snp09.json` |
