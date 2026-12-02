# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0-rc.2] - 2026-12-02

Pre-release. Fixes v2.0.0-rc.1, which the Go module proxy could not serve (`go get` failed): `snp02/aux.go` used a
name Windows reserves ("aux" disallowed as path element component on Windows). The file is now `snp02/auxpow.go`
(no API change), `go.mod` retracts v2.0.0-rc.1, and a test refuses any Windows-reserved file name. Everything else
is as in 2.0.0-rc.1 below.

Aligned releases: sharenotejs 2.0.0-rc.2, sharenotelib 2.0.0rc2.

## [2.0.0-rc.1] - 2026-12-02 [RETRACTED]

Pre-release. The first release since 1.0.0 (2026-04-07, the old SNIP protocol): the SNP-01…09 SDK. The module
path is now `github.com/soprinter/go-sharenote/v2` (it was `/v3` in development; nothing above v1.0.0 was ever
published). This release contains everything listed below — the entries that follow here, and the internal rounds
2.0.0 … 3.6.0 further down, which were never tagged. Depends on `github.com/ohstr/nmilat v0.5.0-rc.55`.

Aligned releases: sharenotejs 2.0.0-rc.1, sharenotelib 2.0.0rc1.


Follows plan-nspd P3 / N0 (§17 upstream work found by the nspd lab, E5).

### Added — sdk/noidle (2026-12-01, V1-NOIDLE: snps spec/v1-noidle SNP-07 §Late)

- `Lateness` (a source that named a parent tip and has served no template on it, from its own ChainEvents and Fulls
  alone; kept across reopens and resyncs), the late grace (1 s doubling per flap, at most 30 s) and the stale code
  `template-late`. Vectors: section `late` (22 cases).

### Fixed — sdk/h5s5 H5S5F1 (2026-11-30, H5 S5 R1)

- `Proven` / `VerifyBlockRow` times saturate at 2^64 − 1 (ATT-02; js/py parity); `FirstReceived` — the one start of a
  status receipt's window for a write path and a verifier (ATT-06); a row naming no announcer verifies no receipt
  (SEC-01: the caller binds the announcer to the row's NSP); `JCS` (RFC 8785, `jcs-number`) moved here from hashub
  (ATT-08). Vectors: proven `at` / block_rows `exported_at` are decimal strings; new block_rows cases (another
  announcer's own version, another submitter, no announcer, export at 2^64 − 1); section `jcs`.

### Added — sdk/h5s5 (2026-11-29, H5-EV-1: snps sdk/h5s5 §Block states)

- `snp07.CanMove` (the SNP-07 move table), `snp07.Proven` (a block's signed verdicts → the state a client shows as
  the NSP's word, with refusals set aside, late arrivals ignored and conflicts listed), `snp07.VerifyBlockRow` (one
  exported block row checked offline: every submit/status receipt valid and naming the row, the time bounds, the
  claim; `RowError`, `ErrRowClaim` = `row-claim`); vectors `can_move`, `proven`, `block_rows`.

### Added — sdk/xfer (2026-11-30, V1-XFER: snps spec/v1-xfer)

- `snp07` transfer request: `NewTransferRequestEvent`, `VerifyTransferRequest` (`TransferRequest`), errors
  `transfer-request` / `transfer-time`, `TransferMaxAge` (7 d) and `TransferMaxAhead` (10 min).
- `AdjustmentBody.counterpart` (10): `AdjustmentBytes` refuses a transfer without a 32-byte counterpart other than its
  key, and a decrease with one (`ErrAdjustCounterpart`, code `adjust-body`).
- Vectors: `adjust` counterpart cases, a `transfer_request` section.

### Added — sdk/spec1 (2026-11-29, SPEC-1: snps spec/snp07-hb-ev-ord)

- `snp07` Heartbeat: `Stream.Read` (a template or a heartbeat; a heartbeat never changes work), `AppendHeartbeat`
  (canonical, zero-alloc), `Freshness` (stream-silent / stream-owed / tip-age), `TipAgeBound`; delivery errors
  `repeat` and `heartbeat`.
- Status receipts (`snp07-status-v1`): `AppendStatusBytes`, `ReceiptSigner.SignStatus`, `VerifyStatus`,
  `StatusNames`, `StateSigned`. Payment receipts (`snp07-payment-v1`): `PaymentBytes`, `SignPayment`,
  `VerifyPayment`, `PaymentNames`, `PaymentCounts`, `PaymentBodyOf`.
- Orders: `Payment.Order`, `Account.Orders`, `CreditOutcome.Surplus`, `NewOrderID`, `OrderIDHex`, `ParseOrderID`.
- Vectors: sections heartbeat, freshness, status_receipts, payment_receipts; orders, the order tag, the auth start
  bound (GO-SHARENOTE-0028).

### Changed — sdk/spec1 (breaking)

- `AccessZapTags` takes the order id; `AccessZapTarget` returns `ZapTarget{Version, Group, Order}` and refuses a
  request without exactly one order. `Stream.Apply` answers `ErrNotTemplate` on a heartbeat and `ErrRepeat` on a
  template repeating the last id.

### Changed — sdk/0026-2004 (2026-11-25, GO-SHARENOTE-0026, HASHUB-2004)

- (GO-SHARENOTE-0026) `snp07.Backs`, `snp07.LaterOf` and the new `snp07.StillHeld` are exported: the backing,
  later_receipt and still-held rules of SNP-07's block report, so a client judging its own kept receipts calls them
  instead of mirroring them (`TestPairRulesAreTheVectors` walks them through the block-report vectors).
- (HASHUB-2004) `AuthCheck` compares `created_at` with `Started` rounded **up** to a whole second: an event of the
  second the NSP started in, the start past that second's first instant, is `auth-replayed` (it may have been accepted
  before a restart). Before, the floored start accepted it a second time.
- (HASHUB-2004 M1) `AuthCheck.Accepted` is called with each accepted event's `created_at` before the call is
  answered (an error refuses it `rate-limited`, retry_after 1), and `snp07.StartAfter(start, highest)` is the later of
  the start and highest + 1 s: an NSP keeping the highest accepted `created_at` across a restart refuses
  `auth-replayed` an event dated ahead of its clock and accepted before the restart (`TestR1FutureDatedReplayAcrossRestart`).

### Changed — N2 SDK fix 6 (n2/sdk-fix6, 2026-11-19, N2SF-41…44)

- (SNPS-0074) `PlanSettles` / `PlanLnPeriods` check the ledger payee / guest form before the books: the error order is
  `ErrSent`, `ErrSettles` (payee form), `*BooksBehindError`, `ErrSettles` (due list). A ledger payee `ln:alice@…` with
  its own good `ln:` payout is no longer reported books-behind. Internally `splitSent` returns the unreadable own
  payments instead of the error; `SplitSent` is unchanged in behaviour.
- (SNPS-0071, SNPS-0073) `Sent` / `SplitSent` / planner docs: a payout payment is one the payout path recorded before
  its pay call, never recognised from tags; `SplitSent` is called once per round and each planner gets its payee's
  bucket (the planners' own `SplitSent` only guards).
- (SNPS-0072) `SentFailed` doc: a payment hash the wallet does not know, once its invoice has expired, is failed.
- Attack tests `TestPayeeFormBeforeBooks`, `TestOneSplitPerRound`; vectors regenerated (plan_settles,
  plan_ln_periods: payee form before the books).

### Changed — N2 SDK fix 5 (n2/sdk-fix4, 2026-11-19, N2SF-36…39)

- **Breaking** (SNPS-0067, SNPS-0070, deletion) `ParsePayee` is deleted; the one payee reader is the exported
  `ReadPayee(tags) (string, error)` (`ErrPayee`): 64 lowercase hex, or `ln:` and a Lightning address as SNP-04 row 3
  writes it (`snp03.IsLightningAddress`, at most `snp04.MaxIdentity` bytes) — a byte check, no `strings.ToLower`, so
  `ln:Ɤ@…`, the Kelvin sign, `ln:alice` and `ln:al ice@…` are refused in every Go/Unicode version. `PayoutRead`, the
  judges (`JudgePayouts` — key payees only — and `JudgeLnPayouts`), the planners and `LnGuestZap` use it: a guest it
  does not read is `ErrPayee` in `LnGuestZap`, `ErrSettles` in `PlanLnPeriods`; a ledger payee not 64 lowercase hex
  is `ErrSettles` in `PlanSettles`.
- (SNPS-0068) New `SplitSent(sent, issuer) (map[string][]Sent, error)`: the whole wallet read once per round into
  per-payee buckets of own, non-failed payments; an own payment whose payee it cannot read refuses the whole round
  (`*BooksBehindError`, every payee). The planners read `sent` through it (whole wallet or a bucket, same plan) and
  their docs say `sent` is every payout payment to any payee, never filtered.
- (SNPS-0069) `ErrSent` also for a `Sent` whose signer is not 64 lowercase hex (upper case, npub, padded) and for an
  issuer key (`Ledger.Issuer`, `LnLedger.Issuer`) not 64 lowercase hex.
- Attack tests `TestReadPayeeASCII`, `TestSentSignerForm`, `TestSplitSent`, `TestOnePayeeReader`; `FuzzReadPayee`
  checks `ReadPayee` against `snp04.ParseUsername`; `FuzzNamed` reads the payee through `SplitSent`. Vectors
  regenerated (check_invoice payout payees, both planners, judge_ln_payouts).

### Changed — N2 SDK fix 4 (n2/sdk-fix4, 2026-11-19, N2SF-34, N2SF-35)

- (SNPS-0065) `PlanSettles` / `PlanLnPeriods`: an issuer-signed, non-failed payment whose payee tag the books cannot
  read (none, two, renamed `payee2`, empty, mis-cased) goes to `BooksBehindError.Payments`, never "another payee's";
  a `Sent` whose zap request has no `Signer` is `ErrSent`. One payee reader `readPayee` (64 lowercase hex, or `ln:`
  and a lower-case address) for `PayoutRead` and the books: `CheckPayoutRequest` now holds `ln:Alice@…`.
- (SNPS-0066) `ErrBooksBehind` doc: how each list clears, the stop covers every offer of the payee, and the operator
  MUST NOT mark a payment failed or drop it unless the wallet shows it failed.
- Attack tests `TestOwnPaymentWithAnUnreadablePayee`, `TestSentWithoutItsSigner`; `FuzzNamed` fuzzes the payee tag;
  `FuzzPayoutReadIsTheZapLevel` pool gains a mis-cased `ln:` payee. Vectors regenerated.

### Changed — N2 SDK fix 3 (n2/sdk-fix3, 2026-11-19, N2SF-32)

- **Breaking** (SNPS-0062, SNPS-0063, deletion) `PlanSettles` and `PlanLnPeriods` refuse books they cannot read with
  `*BooksBehindError` (`errors.Is(err, ErrBooksBehind)`), naming the receipt ids the ledger lacks (`Receipts`) and the
  payment hashes whose tags in form do not add up to their zap's amount (`Payments`), each ascending. Order of the
  refusals: `ErrSent`, then `ErrBooksBehind`, then `ErrSettles`. Deleted: the whole-offer block (`wholeOffer`, the
  `e`-tag offers, the 2^64 − 1 span), which missed a zap with no `e` tag (double pay) and stopped a payee silently
  for ever. A failed payment still names and reads nothing.
- `readSettles` / `readLnPeriod`: one per-tag form shared by `ParseSettles` / `ParseLnPeriods` and the books; the
  books' `period` tag now needs its `<msat>` (positive), as readers do.
- Attack tests `TestSettlesLedgerBehindItsReceipts` (rewritten), `TestBooksBehindWithoutETag`,
  `TestOwnZapOfANewerFormBlocks` (settles2, period2, bonus); `FuzzNamed` checks the lists; `TestDisjointWholeOffer`
  → `TestDisjointAtTheBounds`.
- CLI: `{"error": "books-behind", "receipts": [...], "payments": [...]}`. Vectors regenerated.

### Changed — N2 SDK fix 2 (n2/sdk-fix2, 2026-11-19, N2SF-29)

- **Breaking** (SNPS-0057, deletion) `PlanSettles` never judges the issuer's own payments: every span a settled or
  pending payment names is kept out (as `PlanLnPeriods` since N2SF-24). Deleted: `Sent.SettledAt`, the wallet
  settlement order, `PayoutVerdict.gifts`, the reopen rule and the already-paid-at-full-msat gift. A tag naming a
  receipt the ledger does not hold keeps the zap's whole offer out (pot and periods) until the ledger holds it.
  Attack tests `TestSettlesLedgerBehindItsReceipts`, `TestSettlesOwnRangeNeverRejudged`.
- **Breaking** (SNPS-0058) the books read each `settles` / `period` tag on its own (`named`, `lnNamed`): a zap of the
  issuer's whose zap level does not read (sum, count, `e`, a future tag) still blocks its periods. Attack test
  `TestOwnZapOfANewerFormBlocks`; `FuzzNamed`.
- **Breaking** (SNPS-0061, deletion) `PlanSettles` refuses a due list holding the pot and periods (`ErrSettles`);
  `owedDue.Pot` and the pot test of the fold are deleted. Attack test `TestPotIsPlannedAlone`.
- (SNPS-0060) `LnLedger.Owed` doc: a period has ended once no share accepted inside it can still be recorded.
- `disjoint` merges spans up to 2^64 − 1 without overflow (`TestDisjointWholeOffer`).
- CLI: `sent` entries have no `settled_at`. Vectors regenerated.

### Changed — N2 SDK follow-up R4 fixes (n2/sdk-followup, 2026-11-19)

- **Breaking** (SNPS-0053, N2SF-24) `PlanLnPeriods` never re-judges the issuer's own payments: every period named by
  an issuer zap request for the guest (in form) whose payment is settled or pending stays paid, whatever a judge
  answers for its tags now (a late share, a ledger behind the clock). The ln: gift rule is subsumed and deleted
  (`LnPayoutVerdict.gifts`). `LnLedger.Owed` doc: an ended period's pay is fixed. Attack test
  `TestLnSettledNeverRejudged`.
- **Breaking** (SNPS-0054, N2SF-25, deletion) `LnDue.End` is removed: a due entry is one period by its start; the end
  is the ledger's new `LnLedger.PeriodEnd(offer, start) (end, ok)`. Attack test `TestLnDueIsOnePeriod`.
- (SNPS-0056, N2SF-27, deletion of the N2SF-19 caller rule) `PlanSettles` / `PlanLnPeriods` fold across a gap
  between two due periods that the ledger answers as owing nothing, final (ln: ended) and unpaid — one ledger call
  per pair of neighbours; callers list only owing periods. Attack test `TestPlannersFoldAcrossGaps`.
- (SNPS-0055, N2SF-26) snp08 `FlagBelowMin` doc: no longer "not the guest's action"; a lower minSendable pays it
  sooner, a server whose maxSendable is below twice its minSendable may never take one.
- CLI: `ln_due` entries are `[offer, start]`. Vectors regenerated (plan_settles gaps not final unless a case says
  otherwise; new fold-across-gap, late-share, ledger-behind and A/B/C cases).

### Changed — N2 SDK follow-up R3 fixes (n2/sdk-followup, 2026-11-19)

- **Breaking** (SNPS-0048, N2SF-17) `LnLedger.Owed(offer, start, end) (msat, ok)` answers a span — one ended period
  or a range of consecutive ended ones — in one step (grid arithmetic, summing only periods with pay); ok is false
  past the last ended period. The per-period walk (`lnOwed`) is deleted. `LnDue` gains `End`; due periods are
  ascending and not overlapping. Attack test: a 2^40-period range resolved at once, unknown while not ended.
- (SNPS-0049, N2SF-18) `PlanLnPeriods` keeps the periods of a tag refused already-paid at the guest's pay over them
  paid (a range keeps all of them), as `PlanSettles` does.
- (SNPS-0050, N2SF-19) `PlanSettles` / `PlanLnPeriods` docs: due is every final (ended) unpaid period, those owing
  nothing included, so alternate-period earners fold.
- (SNPS-0052, N2SF-21, deletion) `planBounded`: held is only a period over the most (or all, at a server taking no
  zap); every other unsent period is carried. The total-below-the-least test is gone.
- (SNPS-0051, N2SF-20) `snp07.Client.SetClockOffset` also resets the sweep mark, so a negative offset no longer stops
  the identical-call memory's sweep.
- CLI: `ln_due` entries `[offer, start, end]`; the ln ledger answers spans. p3gen vectors re-expected and extended.

### Changed — N2 SDK follow-up R2 fixes (n2/sdk-followup, 2026-11-19)

- **Breaking** (SNPS-0043/0044/0046, N2SF-10, N2SF-14, deletion of the restart) `PlanSettles` and `PlanLnPeriods`
  return a fourth list, `carried`: `(tags|periods, rest, held, carried, err)`. One linear pass, at most two plans
  (`planBounded`): all owed within the bound below `minSendable` → carried (SNP-08 below-min); else the oldest-first
  plan is sent when it reaches the least; else planned once more without a range from the oldest period owing the
  least alone, the periods before it held; with none, everything held (no-pay-address). 10 000-period attack tests
  (min = max), `FuzzPlanSettles` re-stated on the new invariants.
- **Breaking** (SNPS-0045, N2SF-11) an `ln:` `period` tag may name a range of consecutive periods: `PlanLnPeriods`
  folds a run past 24 periods like `PlanSettles` (a period owing 0 joins a run); `ParseLnPeriods` refuses two tags
  sharing a second (replaces "a start twice"); `JudgeLnPayouts` sums a range from `LnLedger.Owed`, period by period,
  and tracks paid time as spans. `LnLedger` is unchanged. New `FuzzPlanLnPeriods`.
- (SNPS-0042, N2SF-13) `snp07.Client` signs a call identical to an earlier one (one method, one request bytes) one
  second past the earlier one's `created_at`, so a resubmission or immediate reopen is never `auth-replayed`; other
  calls keep the clock's second. `SetClockOffset` forgets those seconds (GO-SHARENOTE-0017, N2SF-PY-1): a client
  ahead of the NSP, refused `clock-skew`, no longer signs its identical retry past the refused `created_at`.
- CLI: `plan_settles` / `plan_ln_periods` output `carried`; p3gen vectors re-expected and extended.

### Changed — N2 SDK follow-up R1 fixes (n2/sdk-followup, 2026-11-19)

- **Breaking** (SNPS-0038, N2SF-1, deletion) a Pay announcement has no `min`: `snp03.Min`, `Pay.Min`, `Pay.Due`,
  `Due`/`DuePay`/`DueCarry`/`DueNone` and `ErrMin` are deleted; a `min` tag is ignored. `PlanSettles(due, sent, l,
  minSendable, maxSendable)` and `PlanLnPeriods(…, minSendable, maxSendable)` take both server bounds: a plan whose
  sum is below `minSendable` restarts after its oldest period owing something; when none reaches it nothing is
  planned and every open period is in `rest` (SNP-08 `below-min`).
- **Breaking** (SNPS-0040, SNPS-0041, N2SF-3, N2SF-4) both planners return a third list, `held`: the periods owing
  more than the bound on their own, left out before folding (a gap the run splits at, so the run behind still folds).
  A nil or non-positive `maxSendable`, or a `minSendable` above it, is bound 0 — every open period held, no error
  (`ErrSettles` is only a due list that is not the ledger's).
- **Breaking** (SNPS-0039, N2SF-2) `snp06.Provider.Receive` refuses a price past `snp05.MaxZapMsat` with `ErrAsk`
  (nothing sent, the order not held); `Quote.Rumor()` and `Message.Rumor()` return `(nip01.Event, error)` and refuse
  (`ErrQuote`) an amount ≤ 0 or past `MaxZapMsat`.
- CLI: plans read `min_sendable` (optional) and write `held`; `payment_script` writes `{"refused": "ask", "kept"}`
  when the price is refused; `min_due` and the `min_payments` output deleted; the Pay output has no `min`.
- Tests: `snp05/n2sf_test.go` (restart, held gap, held list, bounds progress attack, ln bounds), `FuzzPlanSettles`
  with both bounds and `held`, `snp03` `TestPayMinIgnored`, `snp06` provider refusal at …581 / quote at …580.

### Changed — N2 SDK follow-up (n2/sdk-followup, 2026-11-19)

- **Breaking** (SNPS-0001, P3R14-MON-01) `PlanSettles(due, sent, l, maxSendable)` and `PlanLnPeriods(due, sent,
  guest, l, maxSendable)` take the payee server's `maxSendable`: one zap carries at most it and `MaxZapMsat` — the
  range is cut after its last period within the bound (no range below two periods owing something), the other
  periods join oldest first only while the sum stays within it, the rest wait; a period past the bound on its own is
  always left (a hold at the destination, `no-pay-address`) and never blocks the others. A nil or non-positive
  `maxSendable` is `ErrSettles`.
- **Breaking** (SNPS-0022, P3R10-MON-02) `PlanLnPeriods` takes `[]LnDue{Offer, Start}`: end and msat are the
  ledger's (`LnLedger.Owed`), a period owing 0 is dropped as `PlanSettles` drops it.
- **Breaking** (P3R14-AUD-01) `PayoutZap` and `LnGuestZap` refuse a sum above `MaxZapMsat` with `ErrZapAmount`.
- **Breaking** (SNPS-0002, P3R14-COR-01) `snp06.ParseQuote` refuses an `amount` above `snp05.MaxZapMsat`: such a quote
  is `invalid` in `CheckQuote`.
- **Breaking** (SNPS-0003, P3R14-EXT-01, deletion) a Pay `min` is in `msat` or `sat`; `ParsePay` refuses any other
  unit (`ErrMin`), so `Pay.Build` does too. `Pay.Due(msat)` takes the payment in msat only (the unit parameter and
  the cross-unit branch are deleted; `DueNone` is a payment of 0).
- (GO-SHARENOTE-0002, P3R14-LAT-01) `snp08.Report.Rumors` packs parts linearly: each item's JSON size once
  (`evt.TagSize`), a running sum, no trial builds — 10 000 workers at 64 KiB ≈ 0.11 s / 65 MB (was 6.2 s / 5.2 GB).
- (GO-SHARENOTE-0015, P3R14-LAT-02) a report that fits in one rumor is built and read back once (`precheck` — `Check`'s
  pre-checks, now also a worker name or a found block twice across the report — then one build and one read-back); a
  split report is read back whole first (so a bad value is `ErrReport` before any size error), then each part.
- Docs (SNPS-0033, SNPS-0037): `CheckPayoutInvoice`, `PayoutDestination`, `FlagNoPayAddress` — only a request the
  payer itself refuses (not valid by SNP-05 §Zaps, or payout-unreadable) carries no flag; a held payout is paid once
  its destination answers a usable invoice.
- CLI (SNPS-0035, GO-SHARENOTE-0016): `where_to_pay` reads a Pay that is not valid as none (`address: null`); the
  harness reads the server's `min_sendable` / `max_sendable` (and the plans' `max_sendable`) as canonical decimals
  of any length, as the JS and Python CLIs do; `min_due` takes `payment_msat`.
- Parity README (GO-SHARENOTE-0014): no `pay_lightning`, no `d` in the Pay output; plan inputs, `min_due`,
  `where_to_pay` documented as the CLIs read them.
- Vectors: see the snps CHANGELOG (N2); tests `snp03/p3fix14_test.go`, `snp05/p3fix14_test.go`
  (`FuzzPlanSettles` with a cap), `snp08/p3fix14_test.go` (`FuzzReportSplitLinear`, `TestReportSplitScale`,
  `BenchmarkReportRumors10k`).

### Changed — P3 R13 fixes (p3/fix13-all, 2026-11-18)

- **Breaking** (P3F13-1) `ParseZapRequest` refuses an `amount` above `MaxZapMsat` (922337203685477580): such a
  request is `ErrZapAmount` (reason "… at most 922337203685477580"), so `CheckPayoutInvoice` never pays a payout no
  reader can read, and `ZapRequest.Sign` never writes one.
- **Breaking** (P3F13-3, deletion) a Pay announcement's `d` is `lightning` only: `snp03.IsGenesisID`, the `Pay.D`
  field and the `chain` parameter of `snp03.Filter(identity)` are deleted; `ParsePay` refuses any other `d`
  (`ErrD`); `PayoutDestination` and `snp06.WhereToPay` no longer compare `d`.
- **Breaking** (P3R13-AUD-02, deletion) `snp05.ErrReceiptPaymentHash` is deleted: every PaidZap's payment hash is
  the one `ReadZapReceipt` read; the PaidZap doc says the judges trust its fields.
- **Breaking** (P3R13-UX-L03, COR-02, LAT-01) `snp08.Report.Check` writes the report and reads it back with
  `ParseReport` (nothing skipped), keeping only what the rumor cannot show; `Rumors` reads back every part it writes
  (a queue or count past 2^53 − 1, a created_at past it, an unknown flag are the builder's error); `digitsAtMost` is
  deleted.
- Docs: `FlagNoPayAddress`, `CheckPayoutInvoice` (P3F13-2: every hold at the payee's destination), and
  `PayoutDestination` (P3R13-MON-03: one key per version a reader holds).
- CLI (P3R13-ATT-01, PAR-L01): a case's `receipt` is kept as its text; `zap_receipt` reads it with
  `snp01.ReadEvent`, `receipt`/`part`/`pot_audit` decode it; the snp03 output drops `pay_lightning` and a Pay's `d`.
- Vectors: see the snps CHANGELOG (P3 R13); tests `snp03/p3fix13_test.go`, `snp05/p3fix13_test.go`
  (`FuzzZapAmountBound`), `snp08/p3fix13_test.go` (`FuzzReportBuilderReadsBack`).

### Changed — P3 R12 fixes (p3/fix12-all, 2026-11-18)

- **Breaking** (P3F12-1, deletion) a zap receipt whose `created_at` is above 2^53 − 1 is `receipt-invalid`:
  `ReadZapReceipt` uses `evt.CheckSigned`; `evt.CheckSignature`, `snp05.ErrReceiptCreatedAt` and the "receipts past
  2^53 − 1 last, by receipt id" judging order are deleted.
- **Breaking** (P3F12-3) `CheckPayoutRequest` / `CheckPayoutInvoice` hold (`payout-unreadable`) every payout the
  zap level of `JudgePayouts` / `JudgeLnPayouts` refuses without a ledger: new `snp05.PayoutRead` (one `payee` of
  64 lowercase hex or `ln:<address>`, `ParseSettles` with no single of 0 msat or `ParseLnPeriods`, one `e`).
- **Breaking** (P3F12-2) the SNP-08 builders apply the readers' digit bounds: `Report.Check` (and so `Rumors`)
  refuses a rate past 20 digits and a balance amount past 40; `Status.Rumor` returns `(nip01.Event, error)`,
  refusing any status `ParseStatus` refuses.
- `PayoutDestination` documents that `pay` is the current valid version (P3R12-COR-03).
- Vectors: `zap_receipt` read from the receipt's JSON text by the CLI (P3R12-ATT-03), `created_at` 2^53 … 2^64 − 1
  `receipt-invalid`, receipt-level `P` not read, an empty request tag; `check_invoice` payout variants (payee,
  settles, `ln:`); `payout_destination` of a non-valid Pay → `null` (the CLI passes none on a refusal,
  P3R12-MON-01); 4400-digit cases in `snp03-nsp` (`price`), `snp06` (`count`, `expiration`, `from`); an ignored
  4400-digit literal in an SNP-07 report and long amounts in SNP-08 balances skipped for an unknown unit or flag
  (P3R12-EXT-01). `genreceipts` writes receipt `created_at` values at and past 2^53 − 1; `run.sh` names a Python
  without sharenotelib's dependencies once (P3R12-PAR-L04).

### Changed — P3 R11 fixes: the SNP-01 decimal bound (p3/fix11-decimals, 2026-11-18)

- **Breaking** every SNP decimal is at most 20 digits, refused by its length before it is converted (SNP-01
  §Decimals, P3F11-1): `evt.IsDecimal`, `IsPositiveDecimal` and `ParseDecimal` take at most `evt.MaxDigits`; new
  `evt.IsDecimalN`, `ParseBig`, `ParsePositiveBig` and `evt.MaxWeightDigits` (160, SNP-05 `<weight>` and
  `cap_applied`); every `big.Int` read from an event goes through them. SNP-08 `balance` amounts are at most 40
  digits (a longer one makes the report not valid); `ReadBolt11` refuses a leading zero and more than 19 digits
  (`MaxBolt11Digits`); `evt.Read` decides a `created_at` of more than 16 digits by its length; SNP-07
  `ReactionOf` reads `retry_after` with `evt.ParseDecimal`.
- Vectors: 21- and 4400-digit cases per kind (`event_read`, `offer`, `receipt`, `part`, `zap_request`, `bolt11`,
  `zap_receipt`, `judge_payouts`, `judge_ln_payouts`, `quote`, `report`, `ask_status`); `extra.json` and
  `genreceipts` gain long digit runs.

### Changed — P3 R11 fixes: SNP-05 payouts and signatures (p3/fix11-payouts, 2026-11-18)

- **Breaking** (deletion) `ReadZapReceipt` no longer calls nmilat's `nip57.ValidateZapReceiptForRelay`, which decoded
  the bolt11 through the process-wide `nip57.DecodeBolt11` var: the receipt's signature is `evt.CheckSignature` (new:
  `CheckSigned` without the created_at bound, which JudgePayouts places), the recipient cross-check is the receipt's
  `p` = the request's, and nmilat is used only for `ParseZapReceipt` (no bolt11 decode). The nmilat-agreement fuzz
  invariant is gone; `FuzzReadBolt11` / `FuzzBolt11Fields` check the grammar's bounds. A test runs every `snp05.json`
  case with a failing and with nmilat's strict decoder swapped in (P3F11-6, P3R11-EXT-01, LAT-03).
- **Breaking** a receipt reads only when its `e` tags of 2 or more elements are exactly one, equal to its request's
  one `e` (P3F11-3, P3R11-ATT-03, COR-03, AUD-03). `snp05test.Receipt` copies the request's `e`, as a NIP-57 server.
- New `CheckPayoutRequest`, `CheckPayoutInvoice` and `ErrPayoutUnreadable` (`payout-unreadable`): a payer holds a
  payout zap request whose receipt no reader reads — `lnurl`, `nonce`, not exactly one lowercase `e`, two `P` or a
  `P` not 64 hex; `ParseZapRequest` and `CheckInvoice` (order and access payments) unchanged (P3F11-4, P3R11-UX-01).
- **Breaking** (deletion) `PayoutDestination(payee, pay)` returns the first `lightning` destination only; the
  `zappable` fallback parameter is gone — that server failing a check holds the payout (P3F11-5, P3R11-AUD-02).
- `PayoutZap` returns `ErrPayee` for a bad payee, `ErrPayoutOffer` only for a bad offer (P3R11-UX-L01).
- SNP-07 `VerifyAdjustment` and `VerifyBlockReport` verify through `evt.CheckSigned` (lowercase `sig`);
  `AuthCheck.Verify` checks the id, pubkey and sig forms of an event handed in as a struct (P3F11-2, P3F10-9).
- `evt.TestCheckSigned` signs with a fixed key (P3F11-7, P3R11-PAR-02).
- `genreceipts` edits the receipt's `e` (drop, change, re-case, double, relay hint) (P3R11-ATT-04, part).
- Vectors: `snp05.json` (receipt `e` cases, `check_invoice` `payout`, new kind `payout_destination`), `snp07.json`
  (an `adjust` sig in upper case), `snp08.json` (a `found` sig in upper case → `signature`).

### Changed — P3 R10 fixes: SNP-05 receipts (p3/fix10-receipts, 2026-11-18)

- **Breaking** (deletion) `ReadZapReceipt` takes from the bolt11 only its amount and payment hash, by SNP-05's
  grammar (new `ReadBolt11`, `Bolt11`, `MaxBolt11`, `MaxZapMsat`): bech32m, a non-`a–z` currency, a pico amount past
  ⌊(2^63 − 1)/10⌋ msat no longer read; the node signature, description hash and `x` are no longer read. It runs
  nmilat's `nip57.ValidateZapReceiptForRelay` + `ParseZapReceipt` for the NIP-57 checks, never nmilat's BOLT 11
  decoder for the verdict (a fuzz test pins that nmilat reads whatever the grammar reads) (P3F10-2, P3R10-ATT-01,
  MON-01, COR-02, PAR-01, AUD-02, AUD-04, LAT-04).
- **Breaking** (deletion) a zap request with an `lnurl` tag is `receipt-invalid` (P3F10-1).
- **Breaking** (deletion) `ErrZapServerKey` is gone and `receipt-signer` no longer compares the receipt's signer
  with the request's `p`: `p` is the payee's key (P3F10-4, P3R10-UX-01).
- **Breaking** every payout zap needs exactly one `["e", <offer id>]` (`ErrPayoutOffer`): `JudgePayouts`,
  `JudgeLnPayouts`, `ParseLnPeriods`, the issuer's books; new `PayoutZap` builder (p = payee, `payee`, `e`,
  `settles`); `LnGuestZap` writes the `e` (P3F10-5, P3R10-LAT-01).
- `Ledger.ServerKey` / `LnLedger.ServerKey` docs: a reader MUST keep every key it learned (P3F10-7).
- Vectors: new kind `bolt11`; `internal/bech32.Words` / `Checksum`; `snp05test.Raw` writes any invoice word by word.
- Parity: `scripts/parity/fuzz-receipts.sh` + `genreceipts`, a Go-vs-JS-vs-Py differential fuzz of receipt reading
  (P3F10-8, E-CROSS-31).

### Changed — P3 R9 fixes: SNP-05 payouts (p3/fix9-payouts, 2026-11-18)

- **Breaking** a zap receipt counts only after the full NIP-57 read and only signed by the payee's LNURL-pay server
  key, a ledger input (P3F9-1, P3R9-COR-01, PAR-01, AUD-02, ATT-03): new `ReadZapReceipt(ev)` builds a `PaidZap` on
  nmilat's `nip57.ValidateZapReceipt` / `ParseZapReceipt` and `nip57/bolt11` (exactly one `p`, `bolt11` and
  `description`; the description the request's canonical serialization; no `nonce` tag; any feature bit), else
  `ErrReceiptInvalid` (`receipt-invalid`). `Ledger` and `LnLedger` gain `ServerKey(key) bool`; `receipt-signer` now
  means "not a server key, or not the request's `p`", and a zap request the issuer did not sign is refused
  (`ErrPayoutSigner`) before it can take its payment hash's one receipt — a stranger copying a payout's hash, or an
  issuer signing its own receipts, no longer changes any reader's `<paid>`. New `snp05/snp05test` builds real
  receipts over real BOLT 11 invoices.
- **Breaking** `CheckInvoice(zr, server, inv, network, tried)` (P3F9-2, P3R9-COR-02, ATT-01): refuses a request whose
  `p` is not the server's `nostrPubkey` (`ErrZapServerKey`) and an invoice whose `PaymentHash` (new field) is missing
  or already paid or tried (`ErrInvoicePaymentHash`).
- `SentFailed` is final; a pay error or timeout is `SentPending` until the wallet shows the outcome (P3F9-3,
  P3R9-ATT-02). `SettledAt` 0 is a real time (P3R9-AUD-03).
- **Breaking** (deletion) `Due.Msat` is gone: `PlanSettles` takes every amount from `Ledger.Owed`, refuses due
  periods not ascending and a pot owing no msat (P3F9-4, P3R9-MON-01, AUD-01).
- **Breaking** (deletion) nothing owed is no error: `PlanSettles` / `PlanLnPeriods` return empty tags and rest
  (P3F9-5, P3R9-UX-01); errors are only refused input (`ErrSent`, `ErrSettles`). Vectors give `{"tags":[],"rest":[]}`
  and `{"error":"sent"|"settles"}`.
- A tag refused `already-paid` is a gift only at the msat its periods owe; a short or over one reopens (P3R9-COR-03).
- 20 000-payment `PlanSettles` scale test (P3F9-7, P3R9-LAT-01); attack tests and `FuzzReadZapReceipt`.
- Vectors: `snp05-zaps.json` regenerated — `zap_receipt` (new kind), `server_keys`, `check_invoice` `payment_hash` /
  `tried`, `plan_settles` `owed` without `msat`, hash-steal and self-signed receipts.

### Changed — P3 R9 fixes: SNP-03 (p3/fix9-other, 2026-11-18)

- `snp03.PayerClient` caps each answer at the new `MaxPayerAnswer` (64 KiB, as JS and Python; a longer body or a
  `Content-Length` above it fails `ErrPayerAnswer`, so a caller's `io.ReadAll` never reads past it) and refuses a
  first request that is not https (`ErrPayerScheme`), as it refuses such a redirect. New `PayerRead(resp)` reads a
  body within the cap and closes it (P3F9-6, P3R9-UX-02, PAR-03, COR-05).
- **Breaking** `receipt-key-shared` holds in both directions: a version that lists two 32-byte `receipt_pubkey`s at
  one `url` has no usable group either (P3R9-AUD-04); a malformed group's endpoints are not compared, as before, now
  stated in SNP-03 (P3F9-8, P3R9-PAR-02).
- Vectors: `snp03-nsp.json` regenerated ("one url with two receipt_pubkeys in two groups" no group usable; two
  malformed-group cases; the ATT-08 probe repeating `https://nsp1.example.com` carries its key).

### Changed — P3 R8 fixes: SNP-05 payouts (p3/fix8-payouts, 2026-11-18)

- **Breaking** the issuer's books are its own wallet (P3F8-1, P3R8-ATT-01, MON-01, AUD-03): `PlanSettles(due, sent,
  ledger)` takes the issuer's wallet payments (`Sent`: zap request, payment hash, `SentPending` / `SentSettled` /
  `SentFailed`, settle time) instead of a pre-filtered owed list, judges the settled ones in the wallet's settlement
  order and leaves out what they settle, the periods of tags refused `already-paid` (never paid again), and every
  period a pending payment names; an order-free refusal (`unknown`, `not-final`, `range-end`, `amount`) or a zap
  refused whole is owed again. A payee's server back-dating the receipt of a failed (or self-paid) zap request no
  longer makes the issuer pay a range twice. New `PlanLnPeriods` does the same for `ln:` guests; `ErrSent` refuses
  books that are not a wallet's (a hash twice or not hex, an unknown state, a settle time past 2^53 − 1).
- **Breaking** a payment counts for readers only through its one zap receipt (P3F8-2, P3R8-AUD-01, ATT-03, PAR-01,
  MON-04, COR-03): `PaidZap` gains `PaymentHash` and `ReceiptPubkey`; `JudgePayouts` / `JudgeLnPayouts` leave
  unjudged (a `*ReceiptError`: `ErrReceiptCreatedAt`, `ErrReceiptPaymentHash`, `ErrReceiptSigner`,
  `ErrReceiptDuplicate`) a receipt past 2^53 − 1 (listed last, by receipt id), without a payment hash, not signed by
  the zap request's `p`, or not the first of its payment hash in (created_at, id).
- Vectors (`snp05.json`): `judge_payouts` / `judge_ln_payouts` payments gain `p`, `payment_hash`, `receipt_pubkey`,
  verdicts gain `receipt`; `plan_settles` cases gain `sent` and the ledger; new kind `plan_ln_periods`; new cases for
  the back-dated receipt (reader and issuer views), the reopen rule, receipts that do not count, and one zap request
  paid twice with a retry between (`already-paid`, P3F8-3, P3R8-UX-01); case names say `already-paid` (P3R8-COR-07).

### Changed — P3 R8 fixes: SNP-03/07 (p3/fix8-other, 2026-11-18)

- `CheckPayerRedirect` follows the 5th redirect and refuses the 6th, as its doc and JS/Py do (P3F8-4, P3R8-COR-02,
  ATT-04): Go refused the 5th. Test over real https chains of 5, 6 and an A→B→A loop.
- **Breaking** a version listing one 32-byte `receipt_pubkey` at two endpoint urls (in any groups, a skipped endpoint
  included) has no usable group: reason code `receipt-key-shared` (`WhyReceiptKeyShared`), checked after
  `no-endpoint` (P3F8-5, P3R8-AUD-02). Vectors: `snp03-nsp.json` 6 `nsp` + 2 `nsp_group` cases; two `auto_accept`
  cases changed so their versions keep distinct keys.
- **Breaking** client check 1's coinbase shape takes a lock time below the height (the template's, or the
  `AuxCommit`'s for an aux coinbase) and below 500 000 000 (`MaxHeightLock`) instead of lock time 0, so BIP54
  coinbases (lock time height − 1, sequence `fffffffe`) pass (P3F8-6, P3R8-EXT-01). Vectors: `checks` "lock time not
  0" cases replaced by height − 1 (passes), the height, 500 000 000, and the aux height − 1 / height.
- `AuthCheck.Verify` hashes the body once: nmilat no longer checks the payload, `payloadExact` (allocation-free) is
  the only payload check, still last (P3R8-LAT-01); its doc lists the real why order (P3R8-COR-06). Vectors: `auth`
  gains a 0-byte request with the empty string's SHA-256 (accepted) and without a payload tag (`payload-mismatch`)
  (P3R8-UX-L01).
- The `later_receipt` proto comment no longer names `instance_id` as a match key (P3R8-EXT-03).

### Changed — P3 R7 fixes: SNP-07 (p3/fix7-snp07, 2026-11-18)

- **Breaking** a `later_receipt` is the same server's by `receipt_pubkey` alone; `instance_id` is no longer matched
  (P3F7-7, P3R7-AUD-01), so a withholding server writing a new `instance_id` per answer is still accused.
  `Submitted.ReceiptPubkey` (new, the called endpoint's announced key): a receipt signed with any other key —
  another endpoint's of the same version included — counts as missing (`ErrReceiptOther`). Vectors: `receipts`
  inputs gain `submitted.receipt_pubkey`.
- **Breaking** the `not-landed` standing is renamed `handed-on` (`StandingHandedOn`), and the judged tally
  `not_landed` is `handed_on`; its texts state only what the receipt proves: "its node accepted the block", "said it
  delivered the block" (P3F7-9, P3R7-UX-01). A reader may show a faithful translation of a standing's text
  (P3R7-EXT-04).
- The false-refusal re-run's step-2 aux bound is stated in SNP-07; a `reports` vector pins a signed
  `block-malformed` over one `AuxCommit` too many as not backed (P3F7-6, P3R7-COR-02).
- `CheckBlock` runs step 2 (`admits`) before step 3's header / `zchain_leaf` sizes, as the wire path does
  (P3R7-COR-06).
- SNP-07 §Auth reads NIP-98 tags under the one rule SNP-09 uses: `u`, `method`, `payload` of exactly two elements,
  at most one `payload` (else why `shape`), the payload compared byte for byte with the lowercase hex hash (else
  `payload-mismatch`; nmilat's case folding no longer lets a second spelling through) (P3R7-COR-05, ATT-04, EXT-03,
  UX-L03).

### Changed — P3 R7 fixes: SNP-03/05/09 (p3/fix7-other, 2026-11-18)

- **Breaking** payouts are judged in **payment order** (P3F7-4; P3R7-MON-01): `JudgePayouts` / `JudgeLnPayouts` take
  `[]PaidZap` — the zap request with its zap receipt's `ReceiptID` and `ReceiptCreatedAt` — ordered by `PaidBefore`
  (receipt `created_at`, then receipt id); `ZapBefore` is removed and the verdicts carry `Paid` instead of `Zap`. A
  failed zap request paid after its retry no longer takes the retry's range out of `<paid>`.
- The issuer's "treat as paid" rule covers only zaps it has not judged yet (in flight, receipt not seen, unrecorded);
  once judged, a refused tag's period is owed again in full (P3F7-4; P3R7-MON-02, AUD-02) — `PlanSettles` doc.
- **Breaking** the tag reason `paid` is `already-paid` (`TagAlreadyPaid`, P3R7-UX-L02).
- The settled spans are kept sorted and binary-searched: judging n payments is O(n log n) (P3F7-8, P3R7-LAT-01);
  `TestJudgePayoutsScale`, `BenchmarkJudgePayouts10k` (≈ 13 ms for 10 000 one-period payouts).
- `CheckCallback` (vector kind `lnurl_callback`) and `snp03.PayerClient` / `CheckPayerRedirect`: the LNURL-pay
  callback is `https://` with a plain authority, and every connection of a payout — lookup, callback, redirect —
  dials only public addresses, through no proxy, following redirects only to https (P3F7-2, P3R7-ATT-02).
- **Breaking** Pay announcements (P3F7-1, P3R7-ATT-01): every `pay` element after the method is at most 2048 bytes
  (`MaxPayDestination`) and its `%HH` escapes are decoded once — an escape left after that is refused — so a crafted
  `%2525…41` costs linear time; a tag of another method is skipped whatever its other elements (P3R7-EXT-01).
- `::8.8.8.8` (IPv4-compatible `::/96`) is a `public_addr` vector, never public (P3R7-COR-04, PAR-03).
- Vectors: a range end through a non-final part of a period a single names, either end (P3F7-5, P3R7-COR-01); a range
  from the pot to a receipt not held (P3R7-COR-03); period 0 of two offers (P3F7-10); one zap request paid twice with
  a short tag (P3R7-MON-03); a range refused for its amount and repaid; a failed zap request paid after its retry.
- **Breaking** SNP-09 (P3F7-3, P3R7-ATT-03): a price both `keyed` and with a `session` has no usable price
  (`ErrPriceKeyedSession`, from `Validate`, `ParsePrice`, the MCP reader and `Charge`). A body of 0 bytes is no body
  for the caller proof (P3F7-11, P3R7-PAR-02); the `sharenote` tag has exactly two elements (P3R7-PAR-06).

### Changed — P3 R6 fixes: SNP-07 (p3/fix6-snp07, 2026-11-18)

- **Breaking** block reports judged by one pure function (P3F6-3; P3R6-COR-04, ATT-03, AUD-04): `ReportCounter` is
  removed; `Judge(reports, view) Judgement` gives one `JudgedBlock` per (announcer, chain, block) — the strongest
  standing, the evidence (lowest receipt digest, then claim value) and its text — and a reader re-runs it whenever its
  chain view changes, so an accusation is taken back when a reorg lands the block (`Judgement.Against`, `Count`).
- **Breaking** `late` is backed exactly like `withheld` — pending or accepted, no reason, at `tip_height` + 1
  (P3R6-COR-01, ATT-05); `later_receipt` must have the same `instance_id` and `receipt_pubkey` as `receipt`
  (P3R6-AUD-01).
- **Breaking** `WillCount(ev, versions, reg, view) (Judgement, error)` is `VerifyBlockReport` + `Judge` on the one
  report: an invalid report is its error, never "will count" (P3R6-UX-03, AUD-06).
- `ReportClaim.Text(view)` and the `Text*` constants: SNP-07's one standing-text table; the `unconfirmed` text is now
  "pending once, not confirmed by a second receipt" (P3R6-UX-02, UX-L01). Vectors carry each claim's `text`; the
  judged `reports` cases output `valid` per event and `blocks` (no `counted`).
- **Breaking** `ReasonCodes` is a func returning a copy (the display list); a v1 receipt is checked against a
  separate, frozen, unexported list (P3F6-7, P3R6-EXT-02).
- Step 2 on the wire (P3F6-5, P3R6-LAT-01/02): `ReadSubmissionHead` returns the fields step 2 reads from the step-1
  pass; `Verifier.Admit` runs step 2 in the codec before `proto.Unmarshal` (keyless junk is never parsed: 0
  allocations), the interceptor reuses the codec's verdict (no second scan), and the pass walks per-message tables
  instead of descriptors (≈ 3× faster). **Breaking** `Template.Admits` / `CheckBlock`: more `AuxCommit`s than the
  template's is `block-malformed`, unsigned.
- An auth event of another kind, or without exactly one `u` and one `method` tag, is `auth-invalid` why `shape`
  (`WhyShape`), not `bad-sig` (P3F6-6, P3R6-UX-01).
- `decode` vectors output each template's `template_digest` and, with input `share`, its `submission`; the unknown
  `AuxCommit` field cases (a `Full` and an `AuxDelta` upsert) have twins without the field (P3F6-7, P3R6-EXT-01).
- `MaxReportBranch` is 30, as a `CheckedTemplate`'s (P3R6-COR-06); types.proto rule 4 reworded (P3R6-EXT-04).

### Changed — P3 R6 fixes: SNP-03/05/09 (p3/fix6-other, 2026-11-18)

- **Breaking** payouts are judged as one pure function (P3F6-4; P3R6-COR-02, MON-02, AUD-02): `JudgePayouts(zaps,
  ledger)` and `JudgeLnPayouts(zaps, guest, ledger)` replace `CheckPayout`, `CheckLnGuestPayout`, `PaidMsat`,
  `LnPaidMsat` and the ledgers' `Paid`. They judge every zap in the zap requests' (created_at, id) order
  (`ZapBefore`, replaced by the payment order in R7) and return one `PayoutVerdict` / `LnPayoutVerdict` per zap in that order, with `PaidMsat`.
  `ZapRequest.ID` (set by `ParseZapRequest`).
- **Breaking** a single `settles` tag names a period only through its final part: a non-final part is refused
  `not-final`, never "named twice", never cut out of a range (COR-03, MON-03); a range end's period named by a single
  tag makes the zap not in form (AUD-03); a range spanning a non-final period is `not-final` before `range-end`
  (COR-05, MON-05, AUD-05). `PlanSettles` documents that the issuer leaves out every period a sent, not failed zap
  names (MON-01).
- **Breaking** an LNURL Pay destination's host is a DNS name (`IsDomain`), never an IP literal or `localhost`
  (P3F6-2, P3R6-ATT-02); `snp03.PublicAddr` and `snp03.DialControl` (a `net.Dialer` Control) for payers, who dial only
  public addresses (ATT-02, PAR-01). `secret=` is also found behind `%` escapes (ATT-04); `DecodeLNURL` refuses
  non-ASCII data (PAR-04).
- **Breaking** the SNP-09 caller proof has exactly one `u` and `method` and at most one `payload` (one with a body),
  each of two elements, compared byte for byte (P3F6-1, P3R6-ATT-01): `ErrAuthTags`, check 9.
- Vectors: `snp05.json` `judge_payouts` / `judge_ln_payouts` histories (each listed in both orders) replace
  `check_payout` / `ln_payout`; `snp03-nsp.json` pay cases and the new kind `public_addr`; zap-request and order
  relays under the host rule (PAR-02); `snp09.json` caller-proof tag rows (from snps).
- `scripts/parity/run.sh` refuses a sharenotejs `dist` older than its `src`; the README gives the P3 gate invocation
  (COR-10).

### Changed — P3 R5 fixes: SNP-07 (p3/fix5-snp07, 2026-11-18)

- **Breaking** block-report counting (P3F5-2, P3F5-3; P3R5-ATT-01/03, AUD-01): `late` is judged like `withheld`;
  `BlockReport.later_receipt` (field 6) — a valid receipt of the same submission received ≥ 5 s later
  (`LaterReceiptGap`), checked in `VerifyBlockReport` (else `report`); `ReportClaim.StillHeld`; `ReportClaim.Counts()`
  replaced by `Standing(ChainView)` (`accusation`, `landed`, `not-landed`, `unconfirmed`, `unverified`) under the
  reader's `ChainView` (`Landed`: unknown / no / yes); `ReportCounter.Add(r, view)` keeps each block's strongest
  standing, `Count(announcer, standing)` replaces `NotLanded`; `WillCount` for the publishing side's warning (P3F5-8).
- **Breaking** an `x` tag has exactly three elements and the `p` tag exactly two (P3R5-EXT-03, PAR-04).
- **Breaking** step 1 on the wire (P3F5-6, P3R5-LAT-02): `CanonicalSubmissionWire` — one pass, no allocation, before
  `proto.Unmarshal`, in `ReadSubmission` and the server codec/interceptor — with list bounds `MaxSubmissionAux` (255)
  and `MaxSubmissionBranch` (30); `CheckBlock` indexes the submission's `aux` by chain once. A 64 KiB flood of empty
  `AuxCommit`s is refused in ≈ 9 µs with 2 allocations (was 23 ms / 13.6 MB).
- **Breaking** a v1 receipt's chain state must be 0–6 and its reason a v1 code or empty, else `receipt-shape`
  (P3F5-9, P3R5-EXT-02); protos mark the frozen messages `FROZEN` (P3R5-EXT-01).
- **Breaking** `Credit` refuses in one order: `cap-range`, `overflow`, `duplicate`, `payment-horizon`, `unmappable`,
  `received` (P3F5-7, P3R5-UX-01); an unmappable payment received short is held whole at what arrived.
- An unreadable or missing `authorization` value is `auth-invalid` why `header` (`WhyHeader`), not `bad-sig`
  (P3F5-8, P3R5-UX-02).

### Changed — P3 R5 fixes: SNP-01/03/04/05/08/09 (p3/fix5-other, 2026-11-18)

- `snp09.ReadAuth` / `ErrAuthRead` / `MaxAuth`: `Sharenote-Auth` is canonical padded base64 of at most 16 KiB read
  with the strict event reader (`evt.ReadBase64`); `VerifyAuth` no longer calls nmilat's lenient `nip98.DecodeEvent`
  (P3F5-1, P3R5-COR-01/ATT-02).
- **Breaking** `snp05.CheckPayout` returns `*Payout{Spans, Refused}` and `CheckLnGuestPayout` `*LnPayout{Periods,
  Refused}`: zap-level faults are the error, each tag otherwise settles or is refused (`TagUnknown`, `TagNotFinal`,
  `TagRangeEnd`, `TagPaid`, `TagAmount`); `Ledger.Paid` / `LnLedger.Paid` mean "settled by a good tag";
  `ParseLnPeriods` refuses period tags of two offers (P3F5-4, P3F5-5). Vectors carry `refused`.
- `internal/hostrule`: SNP-03's host rule, now also for every relay (`evt.IsWSS`) and stratum URL (P3F4-11);
  `snp03.IsLightningDestination` / `DecodeLNURL` (`internal/bech32`): a Pay `lightning` destination is a Lightning
  address or an https LNURL under the host rule, else `ParsePay` refuses the announcement (P3F5-10).
- `snp04.HelpPoolUsername` / `HelpNIP05Root` (pinned to SNP-04); `snp08.ErrRumorText`: `WrapWith` refuses a rumor
  holding U+FFFD or invalid UTF-8 (P3R5-UX-L02, PAR-02).

### Changed — P3 R4 fixes: SNP-07 (p3/fix4-snp07, 2026-11-18)

- **Breaking** a submission's bytes must be the canonical protobuf of the `BlockSubmission` they decode to (P3F4-1,
  P3R4-ATT-01/AUD-01): `ReadSubmission` (step 1: size, then canonical, else `block-malformed`, never signed),
  `IsCanonicalSubmission`, `SubmissionBytes`; the server interceptor refuses non-canonical `SubmitBlock` bytes before
  the handler (bytes no parser reads included); `OwnCheck` refuses a message with an unknown field; `SubmissionDigest`
  hashes `SubmissionBytes`; `RefusalDisproved` requires the canonical bytes. `CallAuth.Received()` added.
- `RefusalDisproved` is `Rerun` (once per report) + `Disproves` (P3R4-LAT-03/ATT-06); a report whose `template` is
  set must name it as `parent.chain` (P3R4-ATT-05/AUD-06/COR-06).
- **Breaking** `ReportClaim` gains `State`, `Delivered` and `Counts()`; `ReportCounter` counts `withheld` only over a
  pending, not-delivered answer, tallies the rest apart (`NotLanded`) and upgrades a block on a later counting claim
  (P3F4-3, P3R4-ATT-03). A `claim` tag has exactly three elements (P3F4-9, P3R4-EXT-02).
- Template token (P3F4-2, P3R4-ATT-02/AUD-02): `MintToken` / `OpenToken`, 64 bytes = format ‖ key id ‖
  template_digest ‖ 30-byte HMAC-SHA256 — the token path's receipt carries the digest the token holds.
- `ReadAuthHeader`: the `authorization` value read as canonical padded base64, then `snp01.ReadEvent` — the server
  uses it instead of nmilat's lenient `ParseAuthHeader` (P3F4-5, P3R4-COR-01).
- `internal/pjson.Decode` fills the message from the parsed tree (no `strictjson.Append` + `protojson` pass) and takes
  per-field list `Limits`; `DecodeReportContent` caps `aux` and `receipt.body.chains` at 255, `template.aux` at
  `MaxAuxEntries`, branches at 32 — a 32 760-entry content is refused before any entry is read (P3F4-8, P3R4-LAT-02).
- `Credit`: a held hash is `duplicate` before the horizon (P3F4-4, P3R4-MON-01); a cap outside 31–400 d is
  `ErrCapRange` (`cap-range`, P3R4-MON-02).
- Error codes: `time-roll`, `delta-parent`, `cap-range` added; `version-field`, `adjust-mismatch`, `adjust-delta`
  (never returned) removed with `ErrVersionField` and `ErrAdjustMismatch` (P3R4-COR-07, PAR-04/05, UX-L01).
- Vectors `snp07.json`: `auth` gains input `header`; `block_checks` and `reports` gain the non-canonical submissions;
  reports' `claims` entries gain `state`, `delivered`, `counts`, counting cases `not_landed`; new report cases (4-element
  claim, unknown claim alone off the receipt, parent ≠ template chain, unknown scheme in the template, list caps);
  `credits` gain the re-delivery past the horizon and `cap-range`.

### Changed — P3 R4 fixes: SNP-01/04/05/08 (p3/fix4-other, 2026-11-18)

- **Breaking** a gift wrap's seal or rumor holding U+FFFD in any string (raw, `\ufffd`, or an unpaired surrogate
  escape) is malformed: `snp01.ReadPlaintext`, used by `snp08.UnwrapWith` for both layers, so a remote (NIP-46)
  signer's plaintext and the local-key bytes path drop the same wraps (P3F4-10, P3R4-PAR-01). New vector kind
  `plaintext_read` in `snp01-events.json`.
- **Breaking** `snp03.IsDomain` (NIP-05 and Lightning-address domains) refuses a last label all digits or `0x` + hex:
  no dotted quad, no IPv4 shorthand (P3F4-6, P3R4-COR-02); usernames refuse them `nip05-domain` / `ln-address`.
- `snp04.WhyNIP05Root`: a bare domain (a NIP-05 root name as clients show it) is `bad-username: nip05-root`, before
  `pool-username`, unless its `<user>` is a coin address (P3F4-6, P3R4-UX-01). A bech32 look-alike holding a
  non-ASCII character is never case-mapped into an address (P3R4-UX-L02).
- `snp05.PaidMsat`, `snp05.LnPaidMsat`: what an accepted payout adds to SNP-08 `<paid>`, each tag once (P3F4-7);
  `check_payout` / `ln_payout` vectors carry `paid_msat`. New `plan_settles` case: the run with the most periods
  owed folds, not the longest (P3R4-COR-10).

### Changed — P3 R3 fixes: SNP-07 receipts, reports, refusals (p3/fix3-reports, 2026-11-18)

- **Breaking** `ReceiptBody.submission_digest` (field 12, signed after `template_digest`): SHA-256 of the submission
  bytes as received; `Submitted.SubmissionDigest`, checked by `ReceiptNames` (`receipt-other`) (P3F3-1).
- **Breaking** `TemplateParent` → `CheckedTemplate` (adds `slot`, `aux_branch`, `aux`: the whole template the block
  check reads); `TemplateParentOf` → `CheckedTemplateOf`; `ErrTemplateParent` → `ErrCheckedTemplate`;
  `ParentPasses` → `RefusalDisproved` (re-runs `CheckBlock` on the template and the submission the receipt binds).
- **Breaking** `BlockReport.coinbase` → `submission` (the `BlockSubmission` bytes, at most `MaxSubmission`): a
  false-refusal claim is backed only when both digests match and the re-run passes; an aux refusal is no longer
  disproved by its AuxPoW alone (P3R3-ATT-01, AUD-01). The disproof runs after the signatures (P3R3-LAT-03).
- `withheld` is backed only by a `pending` or `accepted` answer with no reason at `tip_height + 1` (P3F3-2).
- A claim value this reader does not know is of a newer version: listed in `VerifiedReport.Unknown`, not counted;
  all-unknown ⇒ `ErrClaimVersion` (P3F3-9). `ParseFeatures` reads the first 32 raw elements (P3R3-EXT-02).
- `snp07.ErrorCode(err)`: the stable code of every snp07 error (SNP-07 §Error codes, P3F3-8); `snp07test.ErrName`
  uses it.
- Client check 1: the commitment and the extra-nonce must lie after the BIP34 height push (`commit-place` /
  `extranonce-place`, P3R3-COR-04).
- Vectors `snp07.json`: receipts gain `submission_digest` (receipt and `submitted`); reports gain `why` and
  `unknown_claims`; new negotiation, check-1, receipt and report cases.

### Changed — P3 R3 strict reading and hosts (p3/fix3-reading, 2026-11-18)

- `internal/strictjson` is a single-pass scanner (no `json.Decoder` tokens): a 1 MiB report of tiny values cost
  220 ms / 110 MB / 3.1M allocations, now it stops at the value budget (5–8 ms on a loaded 12-core host, ≤ 1 allocation per value read, `BenchmarkParseValueFlood`). New
  rules (SNP-01 §Reading JSON): a text that is not valid UTF-8 is refused (no U+FFFD), and at most 65 536 values
  (`strictjson.MaxValues`) — every reader built on it (`snp01.ReadEvent`, `snp08.UnwrapWith`, NSP terms, block
  reports) follows. `pjson.Decode` writes the pruned tree with `strictjson.Append` (P3R3-LAT-01, PAR-01; P3F3-4/7).
- `evt.CheckSigned` (every typed reader's signature check) refuses an object no strict text gives: kind outside
  0…65535, a content or tag string that is not UTF-8 (`evt.CheckShape`, P3R3-ATT-03, PAR-05). README: events from a
  wire go through `snp01.ReadEvent` (P3R3-PAR-02).
- `snp03.IsEndpointURL`: a host ending in a number must be a dotted quad (P3R3-PAR-03, P3F3-5); `urlprobes` gains
  the IPv4 shorthand forms and `xn--` labels that do not decode (P3R3-ATT-04).
- `snp08.ParseStatus`: a status tag without its value is malformed (P3R3-PAR-04).
- Vectors: `snp01-events.json` (`event_hex`, the value budget, kind `event_verify` with `event_object`),
  `snp03-nsp.json` (the new probes), `snp08-asks.json` (kind `ask_status`).

### Changed — P3 R3 money and guest fixes: SNP-04/06/07 (p3/fix3-money, 2026-11-18)

- **Breaking** `snp06.Customer.SetLimit` returns an error: `nil` clears the limit, 0 is a limit no quote meets
  (every quote `over-own-limit`), a negative one is `ErrNegativeLimit`; `Customer.Limit()` added (P3R3-COR-01/UX-01,
  P3F3-3).
- **Breaking** `snp06.Provider.Paid` is no longer exported: `Payment` is the only way an order becomes paid, its hash
  recorded first (P3R3-MON-03). `Provider.PubKey()` added.
- `snp06.Provider.Payment`: a received zap naming no single order (no `e`, an empty one, two) is held whole for
  refund, new outcome `PaymentNoOrder` (`no-order`), record `Order` "" (`HeldFor("")`); the hash is looked up first
  (P3R3-MON-04). Payment records are indexed by order: `Forget` touches only a forgotten order's records
  (P3R3-LAT-02).
- `snp07.Credit`: an unmappable payment's excess is held overpaid (not listed); on `ErrUnmappable` the returned
  account holds the hash and must be stored (P3R3-MON-01). The hash memory is kept `MaxCapSeconds` (or the call's
  cap, when larger) after `settled_at`, so a raised cap never reopens a replay (P3R3-MON-02).
- `snp04.ParseUsername`: a pool's username — a "." in row 4 (`user.worker`) or a coin address (base58check,
  bech32, bech32m) — is `bad-username: pool-username` (`WhyPoolUsername`); rig names are `A-Z a-z 0-9 _ -`
  (P3R3-UX-04, P3F3-8).

### Changed — P3 R2 money fixes: SNP-03…06/08 (p3/fix2-money, 2026-11-18)

- **Breaking** `snp05.Settled` gains `ReceivedMsat` (what the wallet received, at least the invoice's amount);
  `snp05.Received` returns `(request, excess, err)`: an overpaid invoice counts at the request's `amount` and the
  excess is returned for refund; one received short, or with no received amount, is `ErrReceivedAmount`
  (P3R2-MON-05, P3F2-5).
- **Breaking** `snp06`: the provider keeps every payment hash in a provider-wide record (`PaymentRecord`, by hash,
  looked up before the order): a hash seen again — after a restart, a refund, or the order being forgotten — keeps
  its outcome and changes nothing; records outlive their order by `HashKeep` (30 d). `Refunded(hash, now)` refunds
  one payment (`ErrNotHeld` for a hash nothing is held under); `Held()`, `HeldFor(order)`, `PaymentOf(hash)`
  list them. A payment naming an unknown order is held by the provider (`PaymentUnknown`, whole); a taken payment's
  excess is held under its hash. `Entry.Held`, `Entry.PaidHash`, `HeldPayment` are gone; `ProviderStore` gains
  `LoadPayments` / `SavePayment` / `DeletePayment` (P3R2-MON-01, MON-05).
- **Breaking** `snp06.CheckQuote`: a limit of 0 is met by no quote (only nil is "no limit"); the customer's refusal is
  `over-own-limit` (`ErrOverOwnLimit`), apart from the provider's `over-limit` (P3R2-COR-07).
- Vectors `snp06.json` `payment_script`: `held_msat` (every payment held, `[hash, msat]`), step `received`, steps
  `{"op": "refund" | "unpaid" | "forget"}`; new cases for an overpaid invoice, refunds per hash, replay after
  refund and after forgetting, an unknown order held; `quote` cases with a limit of 0.
- **Breaking** `snp05`: a payout zap request is signed by the receipts' issuer — `ZapRequest.Signer` (set by
  `ParseZapRequest`), `Ledger.Issuer()`, `ErrPayoutSigner`; `Ledger.Paid` counts only issuer-signed zaps (a
  stranger's zap is a gift: settles nothing, blocks nothing) (P3R2-AUD-04, P3F2-8).
- **Breaking** `snp05.CheckLnGuestPayout(z, guest, LnLedger)`: issuer-signed, each period one of the issuer's by its
  exact bounds with exactly the guest's pay (`LnLedger.Owed`), never paid before; `ParseLnPeriods` and
  `LnGuestZap` refuse a 0-msat period (P3R2-MON-06).
- `snp05.PlanSettles`: past 24 periods owed, the range folds the run with the most periods owed something (the
  oldest on a tie) — an isolated old period no longer stalls a payout —; 0-msat periods are named only inside the
  range, never as a single tag, a range end or left over. `CheckPayout` refuses a 0-msat single tag and a range
  ending on a period owing nothing (P3R2-COR-01, COR-03).
- Vectors `snp05.json`: `check_payout` and `ln_payout` gain `signer` and `issuer`; `ln_payout` gains `ln_owed`
  (`[offer, start, end, msat]`, strings); new plan, payout and ln cases (stalls, ties, zeros, strangers, short/long
  msat, wrong end, equal/reversed range ends).
- `snp08`: balances are issuer-wide per offer (every rig of the offer; doc, P3R2-UX-01); `FlagPeriodOpen`
  (`period-open`, P3R2-UX-02); `FoundBlock.Reason` — the optional 5th `found` element, the block's SNP-07 reason
  (`ReasonNotDelivered`, `FoundReasons`); a non-code reason is dropped on read, refused by `Check` (P3R2-UX-03).
  **Breaking**: `FoundBlock` literals need field names.
- Vectors `snp08.json`: `report` `found` entries carry a 4th element when a reason is read; `rig_report` rig views
  take a found `reason`; new period-open, found-reason and two-rig cases.
- **Breaking** `snp03.IsEndpointURL`: one exact grammar — `https://` ‖ lowercase LDH host (A-labels, labels 1–63, ≤ 253)
  or bracketed RFC 5952 canonical IPv6 (no zone, no embedded IPv4) ‖ optional port 1–65535 without sign or leading
  zero; no general URL parser (P3R2-ATT-08). Probes in `internal/urlprobes`; vectors `snp03-nsp.json` gain one
  `nsp_group` case per probe (55).
- `snp04`: leading/trailing Unicode `White_Space` is `whitespace` before `forbidden-char` (a pasted newline, P3R2-UX-L01);
  `CheckRig` answers a rig secret written without `!` with `ErrRigNotCritical` (`rig-auth: not-critical`, UX-L02);
  `AuthorizeError` maps an error it does not name to `internal` (`CodeInternal`), never `bad-username` (UX-L07).
  Vectors `snp04.json`: new username cases and kind `rig_auth` (`password`, `rig_secret` → `error`).

### Changed — P3 R2 fixes: SNP-07 (p3/fix2-snp07, 2026-11-18)

- **Breaking** `snp07.Check`: a coinbase (parent and aux) must have one input, a null prevout and lock time 0
  (`ErrCoinbaseShape`, P3F2-2) and start its first script with `HeightPush(height)` (`ErrHeightPush`, P3F2-3); the
  16-byte bound excludes exactly that push.
- **Breaking** receipts: `ReceiptBody.TemplateDigest` signed in the encoding (`TemplateDigest`, `TemplateParentOf`), `AnnouncedVersion.Groups` and `ReceiptKeyListed(..., group, ...)`
  (P3R2-ATT-10); `Submitted.TemplateDigest` / `Refusal` and `ChainBlock.Height` / `Reason` from `OwnCheck`;
  `ReceiptNames` checks heights, `tip_height` ≥ height − 1 and the template digest, and returns `ErrFalseRefusal`
  for a refusal the client's check does not reproduce; `FalseRefusal`, `SubmitReactionOf`, `ParentPasses`.
- **Breaking** block reports: claim `false-refusal` (`NewBlockReportOf` with `BlockReport.Template` / `Coinbase`);
  `withheld` backed by any non-refusal answer; `ReportCounter` by (announcer, chain, block).
- **Breaking** `ReplayGuard`: per-key sets with a time-bucketed expiry and a live count (no nmilat `SeenIDs`, no lock
  across a sweep); `ErrMemoryNearlyFull` apart from `ErrKeyQuota`; `Capacity` 0 means `DefaultReplayCapacity`.
- **Breaking** `Credit`: `Account.Payments` (hashes over the cap horizon), `ErrDuplicate`, `ErrPaymentHorizon`,
  `ErrReceived`; `Payment.ReceivedMsat` and `CreditOutcome.Excess` (`HELD_REASON_OVERPAID`); a 0-s limit holds every
  payment whole. `AdjustmentBytes` refuses a reason outside decrease | transfer.
- `TipTracker` ages a churn of unchecked tips into its lazy check.
- Vectors `snp07.json` regenerated; `descriptors.json` regenerated for the new fields.

### Changed — P3 R2 fixes: strict reading of events, rumors and protojson (p3/fix2-events, 2026-11-18)

- New `snp01.ReadEvent` (`internal/evt.Read`): SNP-01 §Reading an event — keys exact and once (only `id pubkey
  created_at kind tags content sig`; `id`/`sig` optional, `""` read as absent), integer literals only, kind ≤ 65535,
  tags an array of arrays of strings (an empty tag allowed), lowercase hex, nesting ≤ 64. `ErrMalformedEvent`, or
  `ErrCreatedAtRange` for a well-formed event past 2^53 − 1 (CreatedAt saturated past 2^64 − 1, no id computed)
  (P3F2-1, P3R2-PAR-01, ATT-03, PAR-02). `internal/strictjson` holds the JSON layer.
- **Breaking** `snp08.UnwrapWith` reads the seal and the rumor strictly (nmilat's `nip59.Unwrap` with a strict
  opener): a malformed seal is `ErrSeal`, a malformed rumor `ErrRumor`; a rumor past 2^53 − 1 (to and past 2^64) is
  returned without an id for the rig to refuse.
- **Breaking** `snp08`: a `created-at-range` refusal names no rumor — `ParseAsk` sets no `ID`, `Status.Rumor` writes
  no `e`, and `ParseStatus` requires `e` exactly on every other status (P3R2-PAR-02).
- **Breaking** `internal/pjson` (SNP-01 §Reading JSON + SNP-03 §Encoding) for NspTerms and BlockReport content: every
  number an integer literal, a 32-bit integer canonical (number or exact string), a 64-bit integer an exact decimal
  string, bytes canonical padded standard base64, enums by name only (a number is malformed) (P3R2-ATT-05).
- **Breaking** `snp07.DecodeReportContent` / `VerifyBlockReport`: report content read as above; unknown keys are
  ignored outside `receipt` and make the report invalid inside it; `SubmitReceipt.tag` (field 3, `""` =
  `snp07-receipt-v1`): any other tag is `ErrReceiptVersion` (`unknown-version`) in `VerifyReceipt` and in reports
  (P3R2-EXT-01).
- **Breaking** `snp07`: `ParseFeatureList` reads `WorkRequest.features` per element (no split, no trim, first 32
  elements); `Stream.Requested` / `Stream.Features()`: `Template.features` only on the first `Full`, a subset of the
  request, else `ErrFeatures` (a delivery error: reopen) (P3R2-EXT-02).
- Vectors: `snp01-events.json` `event_read` (67 cases), `snp08-asks.json` created_at bound at 2^53 + 1, 2^63 + 5,
  2^64 with no `e`, `snp03-nsp.json` number/bytes/enum forms, `snp07.json` `reports` content rows (+ `unknown_version`
  output), `decode` rows with `requested`, `negotiation` row `feature-list`, `descriptors.json` (SubmitReceipt.tag).

### Changed — P3 R1 fixes: SNP-03…06 and types (p3/fix-snp03-06, 2026-11-18)

- **Breaking** `snp03`: an unknown top-level key of `NspTerms` is ignored, kept in `NSP.Unknowns` for display, never
  compared (P3F-6, P3R1-EXT-01); must-understand additions go through top-level `required_capabilities`.
- **Breaking** `snp03`: `UnusableError{Group, Code, Detail}` and `AskError{Group, Code}` carry the stable kebab-case
  reason codes of SNP-03 §Usable groups / §Auto-accept (`Why*`, `Ask*` constants; `UnusableText`, `AskText` give the
  English sentence); `ErrGroupIDTaken` is the `group-id-taken` code; `errors.Is` matches by code (P3R1-UX-01, UX-14).
- `snp03`: an hourly `price` above 2^64 − 1 msat makes the group unusable (`price`, P3R1-MON-03); a capability name
  follows `^snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}$` (`IsCapability`) and a required list of more than 32 names is never
  known (`MaxCapabilities`, P3R1-EXT-07); `Pay.Due` of 0 is `DueNone` (P3R1-MON-08).
- `types.ErrorCode(err)` returns the stable error code (`address_type`, `marker_payload`, …) in the package's order
  (P3R1-UX-02).
- Vectors `snp03-nsp.json`: reason codes on `nsp_group` and `auto_accept`, `unknowns` on `nsp`, number strings with
  junk (`"12 34"`, `"5000,x"`, a NUL…) on `ppm` / `min_hours` / `priority` / `weight` (P3R1-ATT-01), the price
  bound, one case per reason code; a fee-script auto-accept row that tested an invalid 23-byte script now uses a
  real P2WPKH.
- **Breaking** `snp04.ParseUsername`: a refusal is a `*UsernameError{Why}` (errors.Is `ErrBadUsername`) with the
  stable why (`worker`, `length`, `forbidden-char`, `whitespace`, `key`, `nip05-domain`, `scheme`, `ln-address`,
  `nip05-local`, `rig-name`); a rig name is 1–64 of ASCII `A-Za-z0-9._-`; an identity that looks like a key
  (`npub1…` or 64 hex in any case) is refused `key`; `ln:` addresses are ASCII-lowercased (P3R1-UX-04, UX-09, UX-10,
  PAR-07). `OptionRig` (`!rig=<secret>`), `CheckRig` / `ErrRigAuth` (`rig-auth`), `ErrNIP05Unresolved`
  (`nip05-unresolved`), `AuthorizeError` (the `[24, "<code>: <why>", null]` stratum error).
- `snp04.PotMsat(unit, amount)` (sat ×1000, msat ×1) and `Offer.Pays` false for a lightning pot in any other unit
  (P3F-5, P3R1-MON-02, AUD-09).
- **Breaking** `snp05`: `Settled.PaymentHash` identifies a payment (P3F-4); `Received` refuses one without it
  (`ErrPaymentHash`). A payout zap carries exactly one `["payee", <identity>]`, checked by `CheckPayout` against the
  new `Ledger.Payee()` (`ParsePayee`, `ErrPayee`, P3R1-AUD-07); `Ledger.Receipt` resolves ids to (offer, period) so two
  ids of one re-signed final part are one period (AUD-08); `Ledger.AllFinal` — a range never spans a period without
  its final part — and `PlanSettles` returns `(tags, rest, err)`, folding only a contiguous run (P3R1-COR-03).
- `snp05`: `LnPeriod`, `LnGuestZap`, `ParseLnPeriods`, `CheckLnGuestPayout`: an `ln:` guest's payout names each
  period it pays (`["period", <offer>, <start>, <end>, <msat>]`), never one twice (P3R1-MON-04).
- **Breaking** `snp06`: `Provider.Payment` is idempotent by payment hash — a replay returns its first outcome with no
  message and no second held entry, across restarts (`Entry.PaidHash`, `HeldPayment.PaymentHash`); another hash for
  the same zap request is a second payment (P3R1-MON-01). `CheckQuote` takes the customer's `maxMsat`: an unpriced
  quote without a limit is `unpriced`, one above it `over-limit` (`Customer.SetLimit`, P3R1-ATT-03).
- Vectors `snp05.json` (`plan_settles` with `rest`, gaps; `check_payout` with `payee`, `not_final`, two ids of one
  part; `ln_payout`) and `snp06.json` (`max_msat` quotes; `payment_script` steps with `payment_hash`).

### Changed — snp07 after P3 review R1 (P3-FIX-SNP07)

- **Breaking** `snp07` receipts: `ChainResult.tip_height` in the signed encoding; a body or chain result with an
  unknown field has no encoding (`ErrReceiptShape`); `VerifyReceipt` takes `[]AnnouncedVersion` (announcer, service,
  id, created_at, receipt keys) and accepts a key only when the announcer's newest version of a service at
  `received_at` lists it (`ReceiptKeyListed`, P3F-2), checked before the signature; `Submitted` gains `Announcer`,
  `Group`, `SentAt`, `AnsweredAt` and `ReceiptNames` refuses a receipt outside [sent − 2 s, answered + 2 s]
  (`ErrReceiptTime`). `ReceiptSigner` caches the key and signs with `schnorr.FastSign` (≈ 70 µs, was 255 µs).
- **Breaking** `snp07` block reports: `NewBlockReport` takes a claim per chain; `VerifyBlockReport` returns a
  `VerifiedReport` (claims, receipt digest, author = submitter), refuses claims the receipt does not back
  (`ErrReportClaim`), needs each aux chain's AuxPoW over the report's parent (`snp08.AuxPoW.Link`), bounds the
  content to 1 MiB and checks the cheap parts before any signature; `ReportCounter` counts by (receipt digest,
  chain, block); `Job.AuxPoW` builds the proof.
- **Breaking** `snp07` checks: `CheckOutputs(outs, OutputRule)` — the only zero-value output is one witness
  commitment on a segwit chain (`ErrZeroOutput`), V at least the registry's subsidy at the height
  (`ErrUnderClaimed`); check 1 bounds the parent's first-script bytes of the NSP's own to 16 (`ErrScriptSig`);
  check 7 compares heights with a `TipHeights` view (`ErrHeight`). The fixture's coinbases are now worth their
  chains' subsidies.
- `snp07` templates: counts bounded before decoding (`ErrTooMany`; `MaxAuxEntries` 255, `MaxFeatures` 32,
  `MaxTemplateMessage` 1 MiB as the client's receive limit, `ClientCallOptions`), a stream at most 255 chains
  (`ErrStreamChains`, a delivery error), delta lookups by map (O(n)); `TipTracker` keeps 1024 blocks per chain and
  confirms a tip lazily (`NextHeight` added); `ServerOptions` sets `grpc.MaxRecvMsgSize(MaxSubmission)`.
- `snp07` auth: `AuthCheck.Replay` is a `ReplayGuard` — nmilat's `SeenIDs` with a per-key quota (64 live ids) and a
  reserve for priority keys in front of it (`ErrKeyQuota` ⇒ `rate-limited` for that key only, P3F-3).
- `snp07` access: `Order.Version/Next/NextFrom` and verdict `next-pending`; a 0-s credit limit holds the payment
  whole at its msat, carry unchanged; `AdjustmentBody.previous_paid_until`/`seconds` checked (`ErrAdjustDelta`);
  `EntryHash` via the schema-specific `AppendPrepaidCanonical` / `EntryHasher` (≈ 2.4 µs, 0 allocations, was 20 µs).
- `snp07` refusals and negotiation: class `request` for `block-malformed`, `coinbase-mismatch`, `target-not-met`,
  `block-unknown`, `block-expired` (+ `refused-request`); `ReactionOf(method, code, md)`; reason-code constants
  (`node-rejected` added, `ReasonKnown`); `FeatureName` grammar in `ParseFeatures` (ASCII space/tab trim only, ≤ 32);
  reactions for unknown entitlement cases, credit sources, held reasons, credit and block reasons.
- `SubmissionDigestOf(received)` hashes the bytes received (no re-encoding on the submit path).
- `testdata/vectors/snp07.json` regenerated.

### Changed

- `internal/descriptors` and `testdata/vectors-p3/descriptors.json` (snps `vectors/descriptors.json`): the shared
  protos' fields, enum values and methods, which sharenotejs' and sharenotelib's hand-written tables must equal; the
  CLI's `descriptors` outcome prints the SDK's own (P3 R1 EXT-04).
- **Breaking** `snp08` balance: `Balance.Offer` (the SNP-04 offer's event id) leads the tag
  (`["balance", <offer id>, <unit>, <chain>, …]`), one per (offer, unit, chain), cumulative over the offer's periods;
  `FlagHeld` is `FlagNoPayAddress` (`no-pay-address`), and `FlagBelowMin` (`below-min`) is new (P3 R1 UX-05/13).
- `testdata/vectors-p3/snp01-events.json` (snps `vectors/snp01-events.json`): NIP-01 ids and verdicts over control
  characters, U+007F, U+2028, non-ASCII, surrogate pairs and unpaired surrogates, plus events signed over another
  serialization (SNP-01 §Event ids, P3 R1 PAR-01/02); the CLI's `event_id` kind. Go already follows the rule
  (nmilat's serialization, `encoding/json` reading an unpaired surrogate as U+FFFD); JS (lone surrogates) and Python
  (verbatim controls, the `UnicodeEncodeError` on a lone surrogate) port from the file.
- `snp08` rig: an ask created after 2^53 − 1 is refused `created-at-range` (`ReasonCreatedAtRange`, also accepted by
  `ParseStatus`), naming its rumor and owner — a first version is a final entry kept and persisted under its owner
  until its expiration, a later version leaves the ask as it was (it was refused `invalid-tag` with `e = ""`, or
  ignored, and kept in memory forever). `ParseAsk` sets `Owner`, `ID`, `CreatedAt` with `ErrCreatedAt`.
  `snp08-asks.json` gains the case `created_at bound: …` (P3 R1 PAR-03).
- **Breaking** `types` registry growth (P3 R1 EXT-05/06/10/11/14/15): `Network` gains `NETWORK_ANY` (the z-chain;
  `NETWORK_UNSPECIFIED` is unknown, refused), `Chain.header_format` (`HEADER_FORMAT_BITCOIN80`, the only v1 value;
  `Chain.HeaderFormat`, refused otherwise) and `AddressFormats.p2sh_versions` (in `Chain.Proto`). `NewRegistry` no
  longer refuses two main-net chains sharing a P2PKH version or segwit prefix (an address is read for a named
  chain). `types.RegistryRecords` gives the protojson of every record; `types.json` gains the `registry` section that
  every SDK's built-in registry must equal. `types.proto` and `snp03.proto` carry `option go_package`.
- `cmd/sharenote-vectors` defines outcomes for `types.json` (every section, the registry from the SDK itself), and
  `scripts/parity/run.sh` runs every file whatever an earlier one gave, reporting a failing CLI as a mismatch of that
  file (P3 R1 COR-01 / PAR-04).
- `testdata/vectors` holds exactly snps' `vectors/` set (INT-2): the pre-P3 copies of `snp04`–`snp06` and `snp08`
  (still frozen in `internal/vectors/legacy`) replaced by the generated `snp04-pricing`, `snp05-zaps`, `snp06-zap`
  and `snp08-reports` under snps' names, plus `snp03-nsp.json`, `snp08-asks.json` and `types.json`; `snp03.json`
  synced with snps' P3 file (NSP announcement with `NspTerms` content, no `fee` tag edges). `TestGeneratedCopies`
  keeps each generated copy equal to its source; `TestInSyncWithSNPs` and `scripts/check-vectors.sh` name the
  generated files as flowing to snps, and the script compares every proto with snps `proto/` (the old
  `proto/snp07.proto` path is gone).

- **Breaking** `snp03` NSP announcement (`kind:31725`) is the SNP-03 terms: content `sharenote.snp03.v1.NspTerms` in
  protojson (proto `snp03/proto/sharenote/snp03/v1/snp03.proto`, generated `snp03/snp03v1`), tags `d`, `c`
  (ChainId), `g`, `m` (`fee-only` / `hourly`) checked against the content as sets. `ParseNSP` reads the content
  strictly by scope (an unknown in `NspTerms` itself invalidates the version; inside a group or payment entry it is
  kept for auto-accept); `NSP.Usable` decides a group for a `Reader` (registry, capabilities) — unset means unknown,
  aux chains the reader cannot take are not offered, endpoints without a 32-byte `receipt_pubkey` skipped;
  `Newer` / `SortVersions` / `GroupNewest` order versions; `GroupHolder` / `CheckGroupID` keep group ids unique per
  announcer (`ErrGroupIDTaken`); `AutoAccept` / `AutoAcceptable(old, new, group, reader)` implement §Auto-accept.
  The old `NSP{URL, FeePPM}` form is gone (R-0).
- **Breaking** `snp03` Pay announcement: a `pay` method other than `lightning` is skipped, never refused; `onchain`
  is gone (G-4). `Pay.ID`, `Pay.Lightning`. `IsChainID` is `IsGenesisID`. Provider announcement: `payment` tags
  (`["payment","zap",<lightning address>,<wss>…]`, an unknown case kept and skipped; `Provider.Zap`, G-3).
  `IsLightningAddress`, `IsDomain`. NspTerms content nested deeper than `snp03.MaxDepth` (64, the outermost object
  at 1) is unparseable (PY-1). A `pay` destination carrying a secret (a wallet connection in any case, a
  `secret=` parameter) makes the Pay announcement invalid under any method, not only `lightning`.
- **Breaking** `snp04` offer: `pricing` (`pot`, `per_note` with rate, cap and period, or an unknown case), `stratum`
  tags (url + rig key, at most 8, only without `target`/`via`); `reward` only with pricing pot, `method` only with
  pricing (any method name; `onchain` gone); per_note needs a stratum and exactly one method. `Offer.Pays`,
  `PerNote`, `W`, `Period`, `PeriodOf`, `IsPeriod`; `SpendCap`, `Spent`, `PartAmounts`, `LnGuestPay`;
  `ParseUsername` (`bad-username`; lowering is ASCII only, no Unicode case folding — PY-2), `ParseOptions`
  (`bad-option`). An offer created after 2^53 − 1 has no period (PY-3), nor does a period that would end past 2^53 − 1 (PY-3b).
- **Breaking** `snp05` receipts are pot receipts or per_note parts (`period`, `part`, `final`, `cap_applied`, at most
  700 `n`): `NewPart`, `AuditPeriod` (cap_applied, order, amounts in list order, omission by the minter's claim),
  `Equivocates` for parts. Zaps: `CanonicalZapRequest`, `DescriptionHash`, `ZapRequest`, `ParseZapRequest`,
  `ZapRelays`, `CheckInvoice`, `Received`, `PayoutDestination`; settles: `ParseSettles`, `PlanSettles` (range tag
  past 24 periods), `CheckPayout` over spans. The destination-request DM and BOLT11 parsing are gone (R-0).
- **Breaking** `snp06` quotes state `amount` in msat (no invoice); `CheckQuote` and `NewCustomer` lose the network;
  `Provider.Receive` takes a `PriceFunc` (`ErrAsk` for a price ≤ 0 or above a sat/msat cap); `WhereToPay`,
  `OrderZap`, `Provider.Payment` (taken, or held for refund: late, second, another amount), `Provider.Refunded`.
  `invoice.go` (BOLT11 expiry) is gone.
- **Breaking** `snp07` rewritten for the SNP-07 v1 Template Service (plan-nspd P3.6, R-0: the v0 surface is gone).
  The proto is `sharenote.snp07.v1` (`snp07/proto/sharenote/snp07/v1/snp07.proto`, the source of
  `snps/proto/snp07.proto`): `WorkRequest` with per-chain payouts, `Template{id, token, oneof body {Full, AuxDelta}}`
  with `AuxCommit`/`AuxRef`/`Omitted`, `BlockSubmission` with every field, `BlockResult`/`ChainResult` with
  `delivered` and `auth_error`, `SubmitReceipt`/`ReceiptBody`, `BlockReport`, `BlockStatus`, `ChainEvents`,
  `ChainInfo`, `Account` with `Prepaid`/`next`/`credits`/`held`/`carry`, `AdjustmentBody`, `HeldReason`. In Go:
  `Stream` and `Encoder` (delivery: Full, AuxRef, AuxDelta, coalescing-safe), `Check` (client checks 1–7, returns
  the version taken as accepted) with `TipTracker` (the tip rule), `CheckOutputs`/`FeeOf` (§Outputs, the parent's
  one-unit shift), `Template.Cleared` and `Job.Submission` (a client tests every chain), `CheckBlock` (the NSP's
  block check, B-5, separate from the note check; `Refusal.Signable`), `ReceiptBytes`/`SignReceipt`/`VerifyReceipt`/
  `ReceiptNames`/`AnswerCounts`, `NewBlockReport`/`VerifyBlockReport` (kind:1736), `OrderFit`, `Credit` (version rule
  with the 20-minute grace and its shared budget, seconds and carry, cap, entitlement moves, held reasons),
  `Entitlement.Fold`/`IsFold`, `AdjustmentBytes`/`NewAdjustmentEvent`/`VerifyAdjustment`/`CheckAdjustment`,
  `Canonical` (fields in number order at every depth — Go's deterministic encoder writes a oneof last),
  `EntryHash`/`StateDigest`, `AccessZapTags`/`AccessZapTarget`, the refusal table (`ClassOf`, `Downgrade`,
  `Refusal.GRPCStatus`, `ParseRefusal`), negotiation reactions, and NIP-98 over the exact request bytes on both
  sides (`Client` sends the bytes it signed; `Verifier` hashes the bytes it received; `CallAuth` lets `SubmitBlock`
  verify in parallel). Removed: `FromProto`, `Terms.Announcement/FeePPM/PayoutScript/Tip`, `ParseBlock`,
  `CheckSubmission`, `BlockIDFromDisplay`/`ToDisplay`, `PrepareProto`, the v0 `Client`/`Verifier`.
- `snp07.Credit` and `OrderFit` never wrap (B-12): a credit whose times or amounts would pass 2^64 − 1 is refused
  `ErrOverflow` with the account unchanged; a `credit_cap_seconds` outside 31…400 days reads as unknown.
- `testdata/vectors/snp07.json` is generated here (`go run ./snp07/snp07test/gen`, 288 cases in 19 sections, every
  case's intent asserted while generating) and flows to snps; `scripts/check-vectors.sh --sync` no longer
  overwrites it. The parity extra `submissions` (v0 NSP answers) moved into the vectors' `block_checks`.
- **Breaking** `snp08` reports carry the new tags and scopes (P3.6 part C): `state` (`mining`/`standby`, since)
  replaces `mining` (R-0); `work` (`ask`/`usual`), `d` and `queue` are owners' only; per-worker `since`, `shares`,
  `reject`, `diff` (Z-bit); guests' `balance` in `sharenote.types.v1` units (`lightning-msat`, `chain-sat`,
  `chain-msat`, unpaid = earned − paid, flags `held` / `cap-reached`) and `found` by ChainId with lowercase states.
  `ParseReport(r, scope)` applies the extension rule (unknown tags and values land in `Report.Skipped`) and the
  scope rules (a guest's report: no work/d/queue, at most 256 workers; per-worker tags naming a listed worker).
  `ReportRequest.Owner` is `From`. New: `Authorize` (guests request reports, never ask), `Interval` (a guest's at
  most 300 s), `Subscriptions` (replacement, intervals, a guest's request ending after 10 minutes without
  connection), `RigView.Report` (owner or guest scope), and the `kind:1732` found event — `Found`, `ParseFound`,
  `VerifyFound` (signature, header → block, PoW against its bits, AuxPoW linking for aux chains), `ParseAuxPoW`,
  `AuxPoW.Link`, `FoundFilter`; `Report.Rumors` never writes a part above maxBytes — a worker or block that fits in
  no part alone is `ErrReportItemSize` (`report-item-size`) in any position; an AuxPoW over `MaxAuxPoW` (65 535
  bytes, SNP-02's proof bound; branches ≤ 30 hashes) is refused before decoding (`ErrAuxPoWTooLarge`,
  `auxpow-size`). `snp02.SplitCoinbase`. Vectors: `testdata/vectors-p3/snp08-reports.json`.
- **Breaking** `snp02.NewAuxTree(merkleNonce, chains, maxHeight)` takes the highest height allowed; groups of merged
  chains use `snp02.MaxAuxHeight` (8, N-14). A chain set no height up to the cap separates gives a
  `*snp02.CollisionError` naming the two ids (`errors.Is(err, snp02.ErrSlotsCollide)`), never a 2^30-leaf tree.
- `snp07.Check` (client check 2) refuses a template whose bytes beside the extra-nonce begin or end a partial
  `FA BE 6D 6D` (`snp07.ErrMarkerEdge`): some extra-nonces would otherwise form a second marker. `Job.Coinbase`
  then refuses only an extra-nonce holding the whole marker.
- `snp07.Encoder` messages alias the template's branch hashes as full slices (len = cap), so one template is
  encoded for many clients without copying and a caller appending to a message gets its own array (this replaces
  the interim `Template.Proto` / `PrepareProto` reuse, removed with the v0 surface).

### Added

- Every event and rumor parser refuses a `created_at` above 2^53 − 1 (JS-1, `created-at-range`): `internal/evt`
  `CheckCreatedAt` (and `CheckSigned`), `snp01.ErrEventCreated`, `snp03.ErrCreatedAt`, `snp04.RuleCreatedAt`, the
  `snp05` receipt (malformed) and `ErrZapCreatedAt`, `snp06.ErrCreatedAt` (order dropped, quote, status) and
  `snp08.ErrCreatedAt` (ask, status, report, report request).

- `testdata/vectors-p3/` — `snp03-nsp.json`, `snp04-pricing.json`, `snp05-zaps.json`, `snp06-zap.json`: vectors
  for the P3 rules the snps files do not hold yet, generated by `internal/vectors/p3gen` with hand-stated outcomes;
  `cmd/sharenote-vectors` computes them and `scripts/parity/run.sh` includes them. The snps copies' sections that
  predate the current specs are `null` in the CLI output. The P3 files also port every case of the pre-P3 snps files
  for SNP-04/05/06 (frozen in `internal/vectors/legacy`, which the packages' tests read migrated): answering, via
  events, contributions; pot receipts, cutoffs, audits, equivocation; orders, quotes, statuses, the provider and
  customer scripts, deliveries. The CLI recognizes that layout by content, whatever the file's name.
- `testdata/vectors-p3/snp08-asks.json` (INT-2): the ask side of SNP-08 — the rig script, the queue and expiration
  bounds, ask edges, report requests — ported from snps' `snp08-asks.json` with its expected outcomes unchanged; P3
  kinds `ask` and `rig` in `cmd/sharenote-vectors`. The `snp08` package tests read the frozen
  `internal/vectors/legacy/snp08.json`, so the snps sync of `snp08.json` (now the reports file) does not touch them.

- `types` (`sharenote.types.v1`, proto `types/proto/sharenote/types/v1/types.proto`, generated `types/typesv1`):
  the `ChainID` registry (`Default`, `NewRegistry`, `Lookup`, `ByGenesis`) with the z-chain (0x534E) and
  flokicoin (parent and aux, 0x21, 6-bit mask), dogecoin (0x62), pepecoin (0x3f), trumpow (0xa8), bellscoin (0x10,
  5-bit mask) and litecoin (parent only, `parent_gate` `mweb-parent`, requires `mweb`) on main net and regtest,
  read from each coin's source; per chain the genesis and fork block, roles, chain-id mask and AuxPoW flag, merge
  scheme, address formats (P2PKH, P2WPKH where segwit), decimals (8), subsidy schedule, target interval, block-hash
  function and required capabilities. `Registry.CheckGroup` validates a group at configuration time (roles,
  parent gate, chain ids aliasing under a node's mask, separation within aux height 8, safe version mask);
  `Chain.ParseAddress` / `Address` / `CheckPayoutScript` (N-11); `Amount{unit, chain, value}` in big integers with
  `UNIT_CHAIN_SAT`, `UNIT_CHAIN_MSAT`, `UNIT_LIGHTNING_MSAT`; `MergeScheme`, `Network`, `Role`, `BlockHash` enums
  under the D-a naming rules. go-flokicoin becomes a direct (test) dependency: the flokicoin entries and the
  address codecs are checked against it.
- `snp02.HeightFor(ids, maxHeight)`: the smallest separating height, from the ids alone (slots at height h differ
  exactly when the ids differ in their lowest h bits, whatever the merkle nonce).
- `snp02.AuxTree.Replace(chainID, hash)` (a leaf replaced and its path rehashed, no allocation) and `Clone`.
- Cross-SDK vectors `types/testdata/vectors/types.json` (chain-id grammar, payout addresses and scripts, amounts and
  their arithmetic, group validation, errors by class) for sharenotejs and sharenotelib; regenerate with
  `go test ./types -run TestTypesVectors -update-types-vectors`. Attack tests (cross-chain paste, script-hash
  addresses, marker in a payout, amount overflow and mixing, chain-id homoglyphs, crafted mask aliasing and slot
  collisions, aux height cap exhaustion, marker edges, Replace/Clone misuse, one template encoded concurrently) and fuzz targets
  `FuzzCheckPayoutScript`, `FuzzCheckGroup`, `FuzzAliases`, `FuzzAmountArith`, `FuzzReplace`, `FuzzMarkerEdge`.

### Fixed

- `snp07.Encoder` clips every slice it shares with the template — the coinbase head, middle and tail, handles, ids,
  token, features, an AuxCommit's coinbase and handle — not only the branch hashes: a caller appending to one of
  those fields of its message could write into the template's spare capacity, racing every other client.
- `Chain.ParseAddress` refuses an address whose key hash holds `FA BE 6D 6D` (`ErrMarkerPayload`), as
  `CheckPayoutScript` already did: such an address was accepted at configuration time and its script refused later.
- `NewRegistry` refuses a main-net entry whose id ends in `-regtest` or `-testnet`.

### Known limits

- A bellscoin P2SH address (version 30) is byte for byte a dogecoin P2PKH address: dogecoin accepts it, paying the
  key hash. Every regtest chain shares P2PKH version 0x6f, and bellscoin-regtest Bitcoin regtest's `bcrt` prefix, so
  a regtest address is accepted by every regtest chain. No parser can tell these apart.

## [3.6.0] - unreleased, pending the nmilat release

Not released, as 3.5.0. Follows snps review round R5, the spec track (snps `r5-spec`: SNP-07 client check 3 bounds
the outputs' sum to 64 bits and the accepted fee to 1000000; vectors for the SNP-06 replacement rule and the split).

### Added

- `snp04.Contributions.AddNote(*snp01.Note)`: counts a note the caller already checked answers the offer (the note
  `Answer` returned) without verifying it again; it checks only the note's algorithm (`snp01.ErrMixedAlgorithms`).
  `Add` now counts through it (R5-D-13).
- `sharenote-vectors`: `snp06.json` `status_merge` (`Status.Merge`) and `status_split` (`Status.Rumors`, each
  part's `from`) outcomes, compared across the SDKs by the parity harness (R5-D-11).

### Changed

- Vectors synced from snps `r5-spec`: `snp06.json` `status_merge`, `status_split`; `snp07.json` a template whose
  outputs sum past 2^64 − 1 and a version whose fee is 1000001, both dropped at check 3. `snp07.Check` already
  dropped both (`ErrValue`, `ErrFeeTerms`); sharenotejs and sharenotelib now do the same (R5-D-11, R5-D-12).

## [3.5.0] - unreleased, pending the nmilat release

Not released, as 3.4.0. Follows snps review round R4, the spec track (snps `r4-spec`: SNP-06 statuses may list only
the later notes, `from`; SNP-07 client check 3 against the accepted announcement version, check 1 refuses `bits`
with no target; SNP-08 an expiration bound of 0 is none). **Breaking**: `snp06.CustomerStore` gains `Held` and
`SetHeld`; `snp07.Terms` gains `Announcement`, without which every template fails check 3; `snp06.Provider.Mined`
returns a status listing only the new note (`From` its index) before the order is done.

### Added

- `snp06.Status.From` (the `from` tag: the index of the first note listed; 0 is every note) and `Status.End()`;
  `Status.Rumors` gives each part the `from` of its own first note (R4-B-04).
- `snp06.Status.Merge(later)` and `ErrMerge`: the status that replaces one not yet sent by a later one of the same
  order and state, listing every note either lists (R4-B-04).
- `snp06.StatusResult.Resend`: a status past the notes the customer holds (a gap) applies nothing; resend the
  order. `snp06.Customer.Held()`; `CustomerStore.Held`/`SetHeld` (and on `MemoryCustomerStore`) keep the notes held
  by index (R4-B-04).
- `snp07.Terms.Announcement` (the version the client accepted for the stream) and `snp07.ErrVersion` (R4-C-10).

### Changed

- `snp06.ParseStatus` reads `from` (at most one, a number); a final status, unsplit or as its first part, with
  `from` other than 0 is not valid (R4-B-04).
- `snp06.Provider.Mined`: a status that is not final lists only the note mined, `From` its index; `done` and every
  answer (`Receive` of a held order) still list every note (R4-B-04).
- `snp06.Customer.Status` holds notes by index: a status whose `From` is past them sets `Resend` and applies neither
  its state nor its notes; one that is not grows the notes held to its `End` (R4-B-04).
- `snp07.Check`/`Template.Check`: check 1 refuses `bits` whose compact target is 0 with `ErrBitsTarget` (R4-A-08);
  check 3 refuses a template whose `announcement` is not `Terms.Announcement` with `ErrVersion`, before the outputs
  (R4-C-10).
- `snp08.Config.MaxAhead`: 0 or less is documented as no bound, as SNP-08 §Expiration now says (unchanged
  behaviour; sharenotejs and sharenotelib now agree, R4-A-07).
- The vectors CLI and the parity harness cover the `snp06` status `from` and the customer's `resend`, `snp07`
  `versions` (and `accepted_announcement`) and `snp08` `ahead_bounds`.

## [3.4.0] - unreleased, pending the nmilat release

Not released, as 3.3.0. Follows snps review round R3, the spec track (snps `r3-spec`: SNP-03 Pay and SNP-04 offer
relay lists at most 8; SNP-08 no queue bound set is unbounded; new vector sections `snp01` `one_algorithm`,
`snp07` `share_targets` and `headers`, `snp08` `queue_bounds`; `snp07` `job.share_target`; `snp06` quotes each with
its order and a payment settled exactly at its quote's expiration). **Breaking** for callers that build
`snp06.Terms` by hand for a customer: `NewCustomer` and `CheckQuote` now refuse terms without the order's version and
address (use `TermsOf`), and for Pay announcements and offers with more than 8 relays (now not valid).

### Added

- `snp03.MaxRelays` (8) and `snp03.CheckRelays(relays)`: the relay bound of a Pay announcement, an offer and an
  order — at most 8, each `wss://`; an error matching `ErrRelay`. A list past it is refused, never truncated
  (R3-A-03).
- `snp04.RuleMaxRelays` ("at most 8 relays"): an offer with more than 8 relays is not valid (R3-A-03).
- `snp03.Provider.ID` (set by `ParseProvider`) and `Provider.Address()`.
- `snp06.Terms.Version` and `Terms.Address`, set by `TermsOf`; `Terms.ForOrder(o)` and `ErrTermsVersion` (R3-A-09).
- `snp07.ShareTarget(z, bits)` and `Job.ShareTarget()`: a job's share target, the easier of T(z) and the parent
  target of `bits`; `snp07.ClassifyHeader(h, z, bits)` and `HeaderOutcome` (`Share`, `Block`, `Submit`): a header is
  submitted whenever it clears `bits`, share or not (R3-A-16).

### Changed

- `snp03.ParsePay` refuses more than 8 relay tags; `snp04.ParseOffer` more than 8 relays (`RuleMaxRelays`, checked
  after `RuleRelay`); `snp06.MaxRelays` is `snp03.MaxRelays` (R3-A-03).
- `snp06.NewCustomer` and `snp06.CheckQuote` refuse terms that are not those of the announcement version the order
  names (its `e` and `a`) with `ErrTermsVersion`, before any other check (R3-A-09).
- `snp08.Config.MaxQueue`: 0 (unset) or less is documented as no bound, as SNP-08 §Queue now says (unchanged
  behaviour; sharenotejs and sharenotelib now agree, R3-A-15).
- The vectors CLI and the parity harness cover `snp01` `one_algorithm`, `snp07` `share_targets`, `headers` and
  `job.share_target`, `snp08` `queue_bounds`, and take each `snp06` quote's own `order` (R3-A-14, R3-A-16).

## [3.3.0] - unreleased, pending the nmilat release

Not released, as 3.2.0 (R1-A-07). Follows snps review round R2 part A (snps `r2-spec`: SNP-07 blocks whatever the
Z-bit, template ids unique per NSP, a block sent again answers its earlier result; SNP-08 `want` lowered below the
progress; SNP-03 newest version and `min` units; new vector sections `snp03` `versions` and `min_payments`, `snp07`
`nsp`, new `snp08` steps) and R2-B-02 (SNP-06: a payment settled by the quote's expiration counts whenever it is
matched; new `snp06` `provider_script` steps). **Breaking** for callers of `snp07.CheckSubmission` (it returns a
`Block`), for exhaustive switches over `snp08.Effect` (a new `Complete`) and for callers of `snp06.Provider.Paid`
and `Expire`.

### Added

- `snp03.Newest`, `Current`, `IsVersion`, `Validate` and `ErrNoVersion`: the versions of an address are its author's
  events of its kind with its first `d` whose id and signature check; the newest (`created_at`, then lowest id) is the
  announcement, and `Current` fails when it is invalid — an invalid newest leaves the address without one, never an
  older version (R2-A-06).
- `snp03.Pay.Due(amount, unit)` and `Due` (`DuePay`, `DueCarry`, `DueNone`): `min` compared only in the payment's
  unit, or between `sat` and `msat`; a `min` it cannot compare is `DueNone`, and the payer does not pay by the
  announcement (R2-A-08).
- `snp07.Block` (`Share`, `Note`) and `snp07.ParseBlock`: a submitted merged record checked without its template
  (SNP-01 checks 1–4, SNP-02 checks 1–3), its parent block `ID` and `H`, so an NSP finds a block it already submitted
  before the template lookup and answers its earlier result (R2-A-03).
- `snp08.Complete`: `Apply`'s effect for a version whose `want` is at or below the progress made (R2-A-05).
- `snp06.Provider.Expired(now)` and `Unpaid(id, now)`: `Expired` lists the orders whose quote has expired unpaid,
  in arrival order, and ends none; the caller looks each payment up, then calls `Paid` with its settle time or
  `Unpaid`, which ends the order `failed` `unpaid` (R2-B-02).

### Changed

- `snp07.CheckSubmission` and `Template.CheckSubmission` accept a block that is no share — a header that clears
  `bits` but not T(z) — and return a `Block` instead of an `snp01.Note`; before, they refused it as a note that does
  not verify, so an ask's or order's z above the parent's lost its blocks (R2-A-01).
- `snp08.Rig` ends an ask `done` at once when a version lowers `want` to or below its progress, running or queued;
  before, it stayed live until its next note and, queued, ended `expired` at its expiration (R2-A-05).
- `snp07.MaxZBitForBits` and `ClampZBit` are for a Z-bit the client chooses itself; `Job.Note` and `Mint` say that a
  header clearing `bits` but not T(z) is still a block.
- `snp06.Provider.Paid(id, settledAt, now)` takes the payment's settle time and queues the order when it settled at
  or before the quote's expiration, even when `now` is past it; a payment settled later changes nothing. Before,
  `Paid(id, now)` ran `Expire(now)` first, so a payment made in time but matched after the expiration — a restart, a
  lookup in flight — ended the order `failed` `unpaid` and the customer paid for nothing (R2-B-02).
- `snp06.Provider.Expire` is removed, and no method expires quotes first any more: an order ends `unpaid` only by
  `Unpaid`, after its lookup. An expired quote not yet looked up stays quoted, counts toward `MaxOpen` and is the
  answer to a resend. `unpaid` stays final: a payment matched after it changes nothing (R2-B-02).
- `snp07/proto/snp07.proto` carries the new comments (template ids, the submitted record); the generated code
  changes only in comments.
- The proto sync test reads `$SNPS_DIR`, as the vectors sync test does.
- Parity: `extra.json` gains the `versions`, `min_due` and `submissions` kinds and two `rig` cases.
- `cmd/sharenote-vectors`: `provider_script` steps `paid` (with `settled_at`), `expired` (the ids, as `messages`) and
  `unpaid`; `tick` is gone (R2-B-02).

## [3.2.0] - unreleased, pending the nmilat release

Not released: `go.mod` builds it only against the local nmilat `replace`, and modules that import go-sharenote
ignore `replace`. It is released once nmilat is tagged with the commits it needs and the `replace` is dropped
(R1-A-07).

Follows snps review round R1 part A (snps `9c75ec2`: one number rule, SNP-03 provider `horizon`, SNP-06 `over-limit`
and invoice expiry, SNP-05 equivocation over the cutoff, SNP-08 numbers and `b`, SNP-09 one `sharenote` tag; new
vector sections in `snp03`–`snp09`). **Breaking** for callers of the snp05, snp06, snp08 and snp09 types listed
below. No 3.x was ever released (see 3.0.0), so it is **3.2.0 on the v3 module path**; a strict semver reading
would make it 4.0.0 and move the module to `/v4` for no consumer outside this host.

### Added

- `internal/evt.ParseNumber` and `MaxNumber`: an SNP number counting seconds or items, a decimal without sign or
  leading zeros, at most 2^53 − 1.
- `snp03.Provider.Horizon`, `HasHorizon`, `DefaultHorizon` (86400) and `ErrHorizon`: the provider's `horizon`, at most
  one, a number from 1 to 2^53 − 1; `Event` writes it when set.
- `snp05.Equivocates(offer, a, b)`: `reward`, `pay` or `n` tags differ as sets, or the cutoffs differ (R1-A-05).
  `snp05.LatestCutoff(offer, receipts...)` and `snp05.AuditAt(offer, receipt, found, cutoff)`: several receipts of one
  offer are audited against the latest of their cutoffs; `Audit` is `AuditAt` at the receipt's own `Cutoff`.
- `snp06.InvoiceExpiry` and `InvoiceWithin`: a BOLT11 invoice's own expiry (timestamp plus its first `x`, 3600 s
  without one) from a checksummed bech32 string whose fields end before its signature (R1-A-11).
- `snp06.ReasonOverLimit` (check 9), `Terms.Horizon` and `HorizonSeconds`, `Order.CheckHorizon`, `MaxRelays` (8),
  `RefusedKeep` (600 s), `Decision.QuoteExpiration` (the invoice issuer's deadline) and `ErrInvoiceExpiry`
  (R1-A-06, R1-A-10).
- Stores (R1-A-12, the snp06 types hashub flagged in M13.2 and M13.3): each engine writes every change to a
  caller-supplied store before returning and resumes from it, so a new instance over the same store answers
  exactly as the old one would. `snp06.ProviderStore` / `MemoryProviderStore` (`Config.Store`),
  `snp06.CheckerStore` / `MemoryCheckerStore` with `CheckedNote`, `snp06.CustomerStore` / `MemoryCustomerStore`,
  `snp08.RigStore` / `MemoryRigStore` (`Config.Store`). `snp06.Entry.Arrival` and `snp08.Entry.Arrival` order the
  restored entries.
- `snp09.SpentEntry` (key and the note's binding epoch), `SpentSet.Drop(ctx, through)` and `MemorySpentSet`: entries
  of epoch e are dropped once every acceptor reaches e + 2 (R1-A-15). `snp09.MemorySessions`.
- `cmd/sharenote-vectors`: `tag_edges` (snp03), `offer_edges` (snp04), `equivocation_pairs` (snp05),
  `provider_invoices` (snp06), `ask_edges`, `report_requests`, `reports` (snp08), `keyed` and `sessions` (snp09);
  `extra.json` kinds `offer`, `ask`, `receipt`, `caller_proof`, `report`, and more `provider`, `nsp`, `pay`,
  `report_request`, `order_decision` and `order_quote` cases, at the edges where the SDKs once disagreed.

### Changed

- **Breaking** `snp06.Provider`: `Expire`, `Paid`, `Start`, `Mined`, `Stop` return `([]Message, error)` and `Forget`
  returns `error` (the store's); `NewProvider` refuses a `QuoteTTL` below 1; the quote's expiration is
  `Decision.QuoteExpiration`, and an issued invoice not in BOLT11 form or expiring after it returns
  `ErrInvoiceExpiry`, the order not held. `Forget` drops a refused order at its expiration or `RefusedKeep` after its
  refusal, whichever comes first (R1-A-06).
- **Breaking** `snp06.NewChecker(o, received, store)` and `snp06.NewCustomer(o, terms, received, network, margin,
  store)` take a store (nil: memory); `Customer.Paid` returns `error`; `Customer.Status` returns `(StatusResult, bool,
  error)`.
- **Breaking** `snp08.Rig`: `Ask`, `Tick`, `Mined`, `Stop`, `Fail` return `([]Status, error)` and `Prune` returns
  `error`.
- **Breaking** `snp09.SpentSet.AddAll(ctx, []SpentEntry)` (was `[][32]byte`) and the new `Drop`.
- **Breaking** `snp05.Equivocated(a, b)` is replaced by `snp05.Equivocates(offer, a, b)`.
- `snp03.ParseProvider`: `max` at most 2^53 − 1 (R1-A-01). `snp04.ParseOffer`: `closes` at most 2^53 − 1 (R1-A-03).
- `snp06`: an order with more than 8 relay tags is `invalid-relays`; one expiring more than `horizon` after its
  receipt is `over-limit` (check 9; `busy` is check 10); `CheckQuote` refuses with `invoice` an invoice not in BOLT11
  form or expiring after its quote.
- `snp08`: `priority` is a number, 0 to 2^53 − 1 (negative priorities are refused `invalid-tag`, R1-A-04); `b` is at
  most 65535 bytes; `every`, `queue`, `workers`, last shares, `part` and progress notes are numbers (at most
  2^53 − 1; R1-A-16).
- `snp09.Verifier.Charge`: a call with neither a session token nor notes is unpaid (`ErrUnpaid`), not refused with
  `session`.
- `snp04.Contributions` documents that the reward window is applied with `CountsForReward` before `Add` (R1-A-27).
- `testdata/vectors` synced with snps `9c75ec2`; `scripts/parity/genextra` writes invoices in BOLT11 form.

## [3.1.0] - unreleased, pending the nmilat release

Not released: `go.mod` builds it only against the local nmilat `replace`, and modules that import go-sharenote
ignore `replace`. It is released once nmilat is tagged with the commits it needs and the `replace` is dropped
(R1-A-07).

Follows snps SNP-05's receipt `closed` and late notes (M10.6; `vectors/snp05.json` gains `relay_shown_at`, `cutoffs`
and `malformed`): a receipt of an offer without `closes` may say when the issuer stopped counting, and a note left
out is an omission only when shown on the offer's relays before the receipt's cutoff. Byte-identical outcomes with
sharenotejs 5.1.0 and sharenotelib 6.1.0 on every vector file and `scripts/parity/extra.json`.

### Added

- `snp05.Receipt.Closed` (`closed`, Unix seconds), written by `Event` as the last tag; `snp05.MaxClosed`
  ($2^{53}-1$). `ParseReceipt` reads it and returns a `*MalformedError` for a `closed` repeated, without a value, not
  a decimal without leading zeros of at most `MaxClosed`, or on an offer with `closes`.
- `snp05.Cutoff(offer, receipt)`: the offer's `closes`, else the receipt's `closed`, never later than its
  `created_at`.
- `snp05.Found.Shown`: the earliest time the auditor knows the note was on one of the offer's relays, `nil` when
  unknown; a note found several times counts by its earliest.
- `snp05.Late` (`"late"`) and `Report.Late()`.
- `cmd/sharenote-vectors`: the `cutoffs` and `malformed` outcomes of `snp05.json`; `receipts` audited with
  `relay_shown_at`.

### Changed

- `snp05.Audit`: an unlisted note that answers the offer is an `Omission` only when its `Shown` is before the
  receipt's `Cutoff`; otherwise — at or after it, or `nil` — it is `Late`. Before, every such note was an omission;
  callers that passed no `Shown` now get `Late`.

## [3.0.0] - unreleased, pending the nmilat release

Not released: `go.mod` builds it only against the local nmilat `replace`, and modules that import go-sharenote
ignore `replace`. It is released once nmilat is tagged with the commits it needs and the `replace` is dropped
(R1-A-07).

Follows snps SNP-06 redesigned on relays only and SNP-03's provider announcement without `url` (M13.1, D-N), and
moves every Nostr type and NIP from `github.com/nbd-wtf/go-nostr` to `github.com/ohstr/nmilat` (M14.1, D-O).
**Breaking**: the module path is now `github.com/soprinter/go-sharenote/v3`, the SNP-06 HTTP transport is removed,
`snp03.Provider` has no `URL`, and the API takes and returns nmilat types where it took go-nostr's. Byte-identical outcomes with sharenotejs 5.0.0 and sharenotelib 6.0.0 on every vector
file and `scripts/parity/extra.json`.

### Added

- `snp06` over relays — the rumors, each sent gift-wrapped with `snp08.WrapWith` to the recipient's kind:10050 inbox:
  - `Order` (kind `1724`: `Service` `a`, `Version` `e`, `G`, `Z`, `Identity`, `Binding`/`Bound` `b`, `Count`,
    `Relays`, `Expiration`; `Rumor`, `Provider`), `ParseOrder` (check 1: `ErrKind`, `ErrExpiration` — dropped —,
    `*RefusalError` `invalid-tag`), `Order.Validate(provider, services)` and `ValidateTerms` (checks 2–8);
    `Reason` and its constants, `RefusalError`, `ParseNumber`, `Expiration`, `MaxNumber`.
  - `Quote` (kind `1725`: `Order`, `Invoice`, `Expiration`; `Rumor`), `ParseQuote`; `CheckQuote(rumor, order, terms,
    now, margin, network, paidBefore)` — the customer's check before paying, the cap compared with the BOLT11 amount
    in msat (`snp05.InvoiceMsat`), its `*QuoteError` sentinels `ErrNotForOrder`, `ErrQuoteInvalid`, `ErrPaidBefore`,
    `ErrQuoteExpiring`, `ErrInvoice`, `ErrQuoteUnit`, `ErrOverCap`; `CapMsat`.
  - `Status` (kind `1731`: `State` `queued`/`mining`/`done`/`failed`, `Reason`, `Notes`, `Part`/`Parts`; `Rumor`,
    `Rumors(maxBytes)` splitting into parts, `Records`), `ParseStatus`.
  - The provider: `Decide(cfg, held, rumor, now, open)` (pure: `Drop`, `Repeat`, `Refuse`, `QuoteIt`, `Take`, with
    the cap) and `Provider`, its order book — `Receive(rumor, now, issueInvoice)`, `Paid`, `Start`, `Mined`, `Stop`,
    `Expire`, `Forget`, `Get`, `Open` — answering every resend with the latest message (idempotent by the order's
    rumor id); `Config`, `Entry`, `Message`, `InvoiceFunc`, `Keep`.
  - The customer: `Customer` (`NewCustomer`, `Quote`, `Paid`, `Status`, `Phase`, `Reason`, `Passed`), paying at most
    one quote per order and checking every delivered note once; `Phase`, `NoteResult`, `StatusResult`.
  - `TermsOf(*snp03.Provider)`.
- `snp03.ErrProviderURL`.
- `cmd/sharenote-vectors`: the new `snp06.json` sections (`decisions`, `provider_script`, `quotes`, `statuses`,
  `customer_script`) and `provider_url` of `snp03.json`; `extra.json` case kinds `order_decision`, `order_quote`,
  `order_status`; `delivery` cases take order rumors. `scripts/parity`: order tags at their edges (count, Z-bit, `a`,
  identity, binding, relays, expiration), invoices (upper case, msat precision, zero, unknown multiplier, signet),
  status tags without values, providers with `url`.

### Changed

- **Module path `github.com/soprinter/go-sharenote/v3`** (every import).
- `snp03.Provider` has no `URL`; `ParseProvider` refuses an announcement with a `url` tag (`ErrProviderURL`) — a
  provider is reached at its kind:10050 inbox relays — and `Event` writes none.
- `snp06.NewChecker` takes the new `Order`; a note listed again by a later status is checked once.
- **Nostr through `github.com/ohstr/nmilat`, never `github.com/nbd-wtf/go-nostr`** (decision D-O; breaking for callers
  that passed go-nostr types). Event ids, signatures, vectors and parity outcomes are byte-identical.
  - Types: `nostr.Event` → `nip01.Event`; `nostr.Tags` / `nostr.Tag` → `[][]string` / `[]string`;
    `nostr.Timestamp` → `uint64` (every `CreatedAt`, `Expiration` and `createdAt`/`now` of an event time, such as
    `snp01.Note.Event`, `snp01.NoteEvent`, `snp03.Expiration`, `Pay`/`NSP`/`Provider.Expired`, `snp03.Live`,
    `Withdrawal.Withdraws`, `snp05.NewReceipt`, `NewDestinationRequest`, `DestinationRequest.Reply`,
    `snp08.Status.Rumor`, `Report.Rumors`); `nostr.Filter` → `nip01.SubscriptionFilter` (`snp03.Filter`,
    `snp04.Offer.NotesFilter`/`EventsFilter`, `NotesFilterFor`, `snp05.Filter`) — a `#x` list that is empty matches
    nothing in nmilat, so `NotesFilterFor()` with no ids asks for no notes.
  - Signed events are verified with nmilat's `Verify(WithoutPowCheck())`, so a `nonce` tag is never read as NIP-13
    proof of work; a pubkey must be 64 lowercase hex digits (an uppercase one, which nmilat would hash as lowercase, is
    refused).
  - `snp08` gift wrap is nmilat's `nip59`: `WrapWith(ctx, rumor, sender keys.Sealer, recipient, opt)` seals with
    `nip59.Seal` and wraps with `nip59.WrapSeal` (`WrapOptions.Now` through `nip59.WithNow`, `Expiration` above zero
    through `WithWrapExpiration`); `UnwrapWith(ctx, wrap, recipient keys.Sealer)` opens with `nip59.Unwrap` and maps
    its layer errors to `ErrWrap`, `ErrSeal` and `ErrRumor`. SNP-08's own rules stay: the wrap is a kind 1059 whose
    `p` tag names the recipient, and the seal's pubkey equals the rumor's exactly (`ErrAuthorMismatch`). A rumor whose
    id is set but is not its hash is now refused (`ErrRumor`) rather than given its hash, and a wrap whose plaintext is
    not a kind 13 seal is `ErrWrap` (was `ErrSeal`). `KindSeal`/`KindGiftWrap` are nmilat's.
  - `snp07` and `snp09` sign and verify NIP-98 events with nmilat's event-level `nip98` (`NewEvent`, `SignEvent`,
    `AuthHeader`/`ParseAuthHeader`, `EncodeEvent`/`DecodeEvent`, `VerifyEventAnyPubkey` with the payload tag required
    when the call has a body). `snp07.AuthEventWith`, `WithAuthSigner` and `NewClientWithSigner` take a `keys.Signer`,
    and `Client.Sign` is `Client.Signer keys.Signer`. Verification errors are nmilat's. The base64 event JSON has
    nmilat's key order.
  - `snp05.KindDM` is `nip17.KindChatMessage`; SNP rumor size limits (`snp06.Status.Rumors`, `snp08.Report.Rumors`)
    measure the rumor's JSON as a NIP-59 seal carries it, without `sig`.
  - `go.mod` requires `github.com/ohstr/nmilat v0.5.0-rc.54` with a local `replace` until nmilat's `feat/sharenote-gaps`
    is tagged; a `depguard` rule and `internal/deps` fail on any go-nostr import or `go.mod`/`go.sum` entry.

### Removed

- The SNP-06 HTTP transport: `PostOrder`, `GetOrder`, `Authenticate`, `EventID`, `OrdersURL`, `OrderURL`, `Accepted`,
  `PaymentDue`, `CheckPaymentDue`, `OrderStatus`, `RequestError`, the `Code…` constants, `Scope`, `ValidID`,
  `StatusMining`/`StatusDone`/`StatusFailed`, `MinReadable`, `ErrOrderJSON`, `ErrQuoteForm`, `ErrQuoteOverCap`, `ErrQuoteExpired`, and the JSON
  `Order` body.
- The `nip98` package: nmilat's `nip98` replaces it (SNP-07, SNP-09).
- `snp08.Sealer`, `snp08.SecretKey` and `snp08.NewSecretKey`: a key is a nmilat `keys.Sealer` (`keys.Secret` for a
  plain secret key).
- `snp08`'s NIP-44 vector test: nmilat's `nip44` runs the published vectors.

## [2.9.0] - 2026-11-14

Follows snps SNP-03 §Withdrawal (M5.3a; `vectors/snp03.json` gains `withdrawal` and `expiration_edges`): an author
withdraws an announcement with a NIP-09 deletion (`kind:5`) naming its address in an `a` tag, every version whose
`created_at` is at most the deletion's; an announcement may carry one NIP-40 `expiration`. Byte-identical outcomes
with sharenotejs and sharenotelib on every vector file and `scripts/parity/extra.json`.

### Added

- `snp03.Withdrawal` (`Event`, `Build`, `Withdraws`), `snp03.ParseWithdrawal`, `snp03.KindDeletion`,
  `snp03.IsAnnouncementKind` and `snp03.ErrWithdrawalAddress`: the deletion that withdraws announcements of its own
  key; `a` tags naming another key's address, another kind or a malformed address withdraw nothing.
- `snp03.Withdrawn(ev, deletions)` and `snp03.Live(ev, deletions, now)`: whether a client still lists an
  announcement — neither withdrawn by a validly signed deletion it holds nor expired.
- `snp03.Expiration`, `snp03.MaxExpiration` ($2^{53}-1$), `snp03.ErrExpiration`; `Expiration`, `HasExpiration` and
  `Expired(now)` on `Provider`, `NSP` and `Pay`, written by `Event` as the last tag.
- `cmd/sharenote-vectors`: the `withdrawal` and `expiration_edges` outcomes of `snp03.json`; `extra.json` case kinds
  `withdrawal` and `deletion`. `scripts/parity`: tampered and non-`kind:5` deletions, relay hints, `a` tags in another
  case or with a leading zero, a `d` with colons, deletions far ahead or a second early, expirations at the edges.

### Changed

- `ParseProvider`, `ParseNSP` and `ParsePay` refuse an announcement with more than one `expiration` tag or one that
  is not a decimal without leading zeros of at most $2^{53}-1$ (`ErrExpiration`); such a tag was ignored before.

## [2.8.1] - 2026-11-14

Follows snps SNP-09 §MCP and SNP-06 numbers as written (M0.20; `vectors/snp09.json` gains `mcp_errors`,
`vectors/snp06.json` gains `order_bodies`): the MCP error's numbers, `code` included, count only as JSON integers in
digits — `7`, never `7.0`, `7e0` or `-0` — and a `code` written otherwise is neither `402` nor `503`. go-sharenote
already refused fractions and exponents (encoding/json into integers); `ParseMCPError` was lax elsewhere.
Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and `scripts/parity/extra.json`.

### Fixed

- `snp09.ParseMCPError` reads the error strictly, each `data.prices` number token through the header's number rule
  as written (shared with `ParsePrice`). It refused before but now also refuses: `size: 0` (read as absent, so
  256), an absent or `null` `epoch` or `until` (read as 0), keys in another case (`"Code"`,
  `"EPOCH"`: encoding/json matched them), and a `data.error` that is not a `Sharenote-Error` value (any string, or
  `null`, was taken).
- `cmd/sharenote-vectors`: the `mcp_errors` outcome of `snp09.json` and `order_bodies` of `snp06.json`; the
  `mcp_error` case kind of `extra.json` takes the error as JSON text (`json`) and gives `no_price`, `price_header`,
  `error`. `scripts/parity`: `mcp_error` cases for each way to write a number (`503.0`, `5.03E+2`, `-503`, `"503 "`,
  duplicate keys, a 402 whose numbers carry fractions, exponents or `-0`), and `price` cases for `g` (empty,
  uppercase, with `=`) and numbers with a fraction, exponent or sign.

## [2.8.0] - 2026-11-14

Follows snps SNP-09 answer past the last epoch (M0.19; `vectors/snp09.json` gains `no_price`): a service with no
epoch to advertise answers each charged call that no session covers `503 Service Unavailable`, without
`Sharenote-Price`; over MCP `{"code": 503, "message": "Service Unavailable"}`. Byte-identical outcomes with
sharenotejs and sharenotelib on every vector file and `scripts/parity/extra.json`.

### Added

- `snp09.ErrNoPrice` and `snp09.StatusNoPrice` (503): a service whose `Epochs.Window` returns `ErrEpochRange` has
  no price.
- `snp09.Verifier.Pay` and `Charge` take a nil offer as a service with no price: `ErrNoPrice`, paid or not, nothing
  spent; `Charge` still serves a call a valid session token covers.
- `snp09.NewMCPNoPrice`, `MCPNoPrice`, `MCPNoPriceCode`, `MCPNoPriceMessage`: the 503 JSON-RPC error, without `data`.
- `snp09.ParseMCPError` returns `ErrNoPrice` for a JSON-RPC error whose code is 503 (was: `ErrMCPError`), so a
  client tells "no price" from a malformed 402.
- `cmd/sharenote-vectors`: the `no_price` outcome of `snp09.json` and the `mcp_error` case kind of `extra.json`;
  `scripts/parity`: `mcp_error` cases (the 503 by its code, a 402 with a price, near misses).

## [2.7.1] - 2026-11-14

Follows snps SNP-09 epoch schedule (M0.18; `vectors/snp09.json` gains `schedule_edges`), the rule 2.7.0 settled in
code. No API change. Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and
`scripts/parity/extra.json`.

### Added

- `snp09`: `TestVectorsScheduleEdges` holds `Schedule.Validate`, `Schedule.End`, `Epochs.Recover` and
  `Epochs.Window` to the vectors' verdicts (invalid schedules, an `until` of exactly 2^53 − 1 and one past, epochs
  2^32 − 1 and 2^32, recovery near 2^32, a 30-day period).
- `cmd/sharenote-vectors`: the `schedule_edges` outcome of `snp09.json`, and the `epochs` case kind of `extra.json`
  (one epoch state fed clock and recovery steps, with what it advertises and the highest epoch after each).
- `scripts/parity`: `epochs` cases — the clock stepping back, reaching epoch 2^32 or an `until` of 2^53, refused
  recoveries leaving the floor, a 30-day period near its last epoch, the largest schedule, invalid schedules.

## [2.7.0] - 2026-11-14

Bounds the epoch schedule a service configures, and every epoch it advertises (M0.17). No wire change; parity with
sharenotejs and sharenotelib is unchanged. A minor release, not a patch: `Epochs.Recover` now returns an error, which
changes its method type (call statements still compile; a caller holding `Recover` as a `func(uint32)` value does not).

### Added

- `snp09.Schedule.Validate`: `E0` at least 0, `Period` at least 1, and `E0 + Period` (the end of epoch 0) at most
  2^53 − 1. Any period a service can use is valid, a monthly one included.
- `snp09.Schedule.End(e) (uint64, error)`: when epoch `e` ends, `ErrEpochSchedule` for an invalid schedule and the
  new `snp09.ErrEpochRange` when that is above 2^53 − 1 (SNP-09 §Price), computed without overflow.

### Fixed

- `snp09.Schedule.Until` computed `E0 + (e+1)·Period` in int64 and wrapped for a large `Period` or `E0`, advertising
  a garbage `until`. It now returns `End(e)`, or 0 when `End` refuses; `Schedule.At` returns 0 for an invalid
  schedule and no longer overflows on `now − E0`.
- `snp09.Epochs.Window` returns `ErrEpochSchedule` for an invalid schedule (was: only a period below 1) and
  `ErrEpochRange` when the epoch is 2^32 or more (was: capped at 2^32 − 1) or the `until` it would advertise is
  above 2^53 − 1; it then advances nothing.

### Changed

- `snp09.Epochs.Recover` returns an error: `ErrEpochSchedule`, or `ErrEpochRange` when the floor `h + 2` is 2^32 or
  more (was: capped at 2^32 − 1, a floor below `h + 2`) or its `until` is above 2^53 − 1, leaving `Floor` unchanged;
  the service then has no epoch left to advertise and must stop accepting payments. Calls that ignore the result
  still compile.

## [2.6.0] - 2026-11-14

Follows snps SNP-09 number bounds (M0.16; `vectors/snp09.json` gains `price_edges`). Byte-identical outcomes with
sharenotejs and sharenotelib on every vector file and `scripts/parity/extra.json`.

### Added

- `snp09.MaxNumber` (2^53 − 1) and `snp09.MaxSession` (2^32 − 1).
- `scripts/parity`: the `price_edges` outcome of `snp09.json`, and price cases at the number bounds (the largest
  `session` and number, the first invalid ones, 2^63, 2^64, a leading zero, 400 digits).

- `.golangci.yml` (golangci-lint v2: errcheck, govet, ineffassign, unused, staticcheck, gosec, revive, bodyclose,
  noctx, exhaustive, misspell, unconvert; gofmt and goimports) and a `lint` CI job pinned to golangci-lint v2.12.2.

### Changed

- A `session` above 2^32 − 1 and any other price number above 2^53 − 1 is out of range (SNP-09 §Price):
  `ParsePrice`, `ParseMCPError` and `Offer.Validate` refuse it with `ErrPriceField`. `session` was accepted up to
  2^63 − 1, where `Charge`'s `time.Duration(session)·time.Second` overflowed above ~9.2·10^9 s; `until` and `period`
  up to 2^63 − 1 and `max` and `size` up to 2^64 − 1, where sharenotejs refused anything above 2^53 − 1.
- `Verifier.Charge` refuses an offer whose `session` is above `MaxSession` with `ErrPriceField`, before any check.
- `snp05` (`pay` tag of a receipt) and `snp06.Order.IdentityKey` decode their 32-byte hex through
  `internal/evt.ParseHex32`, which validates and decodes in one checked step; the `hex.Decode` results were
  discarded (the input was validated first, so they could not fail).
- The code passes the linters: errors checked in the vector tool, the table generator and tests; staticcheck
  simplifications; U+200D written as `\u200d` in test literals; unused parameters and builtin-shadowing names
  renamed; gofmt / goimports applied.

## [2.5.0] - 2026-11-14

### Added

- `snp08.MaxTweak` (two days): how far back gift-wrap timestamps are randomized, for readers that overlap a
  resumed subscription of gift wraps.

## [2.4.0] - 2026-11-14

Follows snps SNP-08 expiration bound and forgetting (M6.4; `vectors/snp08.json` updated), and gift wraps over a key
that keeps its secret (M6.5). Additive within v2: `Wrap` / `Unwrap` keep their signatures and become thin wrappers
over `WrapWith` / `UnwrapWith`. Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and
`scripts/parity/extra.json`.

### Added

- `snp08.Sealer`: a key that signs and holds NIP-44 v2 conversations (`PublicKey`, `Sign`, `Encrypt`, `Decrypt`);
  `snp08.WrapWith(ctx, rumor, sender Sealer, recipient, opt)` and `snp08.UnwrapWith(ctx, wrap, recipient Sealer)`,
  which wrap the sealer's error (such as a locked keyring) with `%w`. `snp08.SecretKey` / `NewSecretKey` is the
  Sealer of a plain hex secret key.
- `snp08.MaxExpiration` (2^53 − 1) and `snp08.ParseExpiration`.
- `scripts/parity`: a `forget` rig step and a `report_request` case kind, with cases for the expiration bound and
  forgetting.

### Changed

- An `expiration` above 2^53 − 1 is not valid (SNP-08 §Expiration): `ParseAsk` and `ParseReportRequest` reject it
  and `Apply` / `Rig.Ask` drop an ask carrying it; the bound was 2^62.
- `snp08.Rig.Prune` forgets a final ask once its expiration has come (expiration ≤ now); it waited one second more.
- `snp08.Unwrap` (through `UnwrapWith`) requires the wrap's `p` tag to name the recipient, and `Wrap` refuses a
  recipient that is not an x-only key before sealing.
- `internal/vectors`: the snps sync test reads `$SNPS_DIR`, else `../snps`, as sharenotejs and sharenotelib do.
- `VERSION` was left at v2.2.0 by 2.3.0; it now follows the release.

## [2.3.0] - 2026-11-14

Follows snps SNP-08 progress and expiration (M6.3, from hashub's asks engine; `vectors/snp08.json` updated).
Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and `scripts/parity/extra.json`.

### Changed

- `snp08.Rig`: once an ask has notes every status for it carries `Progress` — queued after preemption, refused later
  version, done, expired, failed, and a final status answered again — not only the periodic `Progress()` status.
- `snp08.Apply` / `Rig.Ask`: an ask without a valid `expiration` (a decimal) is dropped without a status, like one
  without a valid `d`, whatever the ask's state; it was refused `invalid-tag`.
- `snp08.Rig.Mined`: a weight below 1z00's is no note and adds nothing (SNP-01: z ≥ 1).

### Fixed

- `snp08.Status.Rumor` wrote an empty progress Z-bit (which `ParseStatus` rejects) for a progress below 1z00, of no
  notes, or beyond the read-back range; such progress is now no tag, so `Rumor` writes only what `ParseStatus`
  accepts.
- A refused first version kept `Expiration` 0 when an invalid tag preceded its `expiration`, so `Rig.Prune`
  forgot it at once; it is now kept, final, until its expiration.
- `snp09`: the scheme is compared in ASCII, not by Unicode case folding (`httpſ://` no longer passes as `https`).

### Added

- `snp08.Progress.ZBit`: the progress tag's read-back Z-bit, false when the progress is no tag.

## [2.2.0] - 2026-11-14

Follows the snps clarifications "batch 4" and SNP-07 time rolling (snps `main` 9d22a4e, 3b50fac; no vector
changes), and the follow-ups hashub's mining core found (M3.6). Additive within v2; `snp09.Origin` is stricter, as
SNP-09 now requires. Byte-identical outcomes with sharenotejs and sharenotelib on every vector file and
`scripts/parity/extra.json`.

### Changed

- `snp09.Origin` takes only a payable URL, parsed by RFC 3986 (no longer `net/url`): scheme `https` (`http` is now
  refused), a domain-name host — IP literals refused, bracketed or a host ending in a number (`127.0.0.1`, `127.1`,
  `0x7f.1`, `2130706433`) — no user information, no percent-encoding in the host, no whitespace, control character
  or backslash anywhere, a decimal port up to 65535 (leading zeros normalized).
- `internal/uts46` maps on the Unicode 15.0 IdnaMappingTable (`table.go`, generated by `./internal/uts46/gen`; was
  NV8/XV8 ranges from 18.0.0 over x/net's own tables, which follow the Go toolchain: 15.0 before go1.27, 17.0 after)
  and checks every code point of the result against it: U+1E9E maps to `ss`; code points assigned after 15.0 are
  refused as U-labels and as A-labels.
- `snp07.Job.Coinbase` refuses an extra-nonce that puts a second FA BE 6D 6D in the coinbase
  (`ErrExtranonceMarker`); `snp07.NewJob` refuses such an aux root (`ErrAuxRootMarker`).
- `snp07.Job.Note` no longer runs the identity's secp256k1 check (`NewJob` validated it once).

### Added

- `snp07.Job.Mint`: Note and verification (record checks 1–5) without a second key check — note-mint p50 20 µs →
  1.5 µs on the vector job (Note + `snp01.Verify`: 20 µs → 11 µs).
- `snp01.ValidatedIdentity` (`ValidateIdentity`, `AppendRecord`, `VerifyInto`): encode and verify records of an
  identity validated once.
- `snp07.NewJobFromHash`: a job from a cached z-chain hash.
- `snp07.MaxZBitForBits` and `snp07.ClampZBit` (SNP-07 §Blocks: a client's note target is at least the parent
  target, so every block is a share; 1z00 on regtest); `ErrBitsTarget`.
- SNP-07 time rolling: `snp07.MaxTimeRoll` (600), `Template.CheckTime`, `Job.HeaderAt` (a header at a rolled time;
  `ErrTimeRoll` outside time … time + 600), `Template.CheckSubmission` (the NSP check with the rolling range).
- `snp07.BlockIDToDisplayBytes` / `BlockIDFromDisplayBytes`: `[32]byte` block-id reversal beside the hex helpers.
- `nip98.Unsigned`, `nip98.SignFunc`, `nip98.BuildWith`, `nip98.SecretKeySigner`: NIP-98 events signed by a
  keyring or a NIP-46 bunker (a changed or badly signed event is refused, `ErrSigner`); `snp07.Client.Sign`,
  `snp07.NewClientWithSigner`, `snp07.AuthEventWith`, `snp07.WithAuthSigner`.
- `scripts/parity`: payable-URL cases (IP forms, user information, percent-encoding, whitespace, backslash, ports,
  Unicode 15.1/16.0 code points, ẞ, ordinary IDNs), `block_zbit` and `time_roll` kinds.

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
