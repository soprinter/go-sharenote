// Package snp05 implements SNP-05, Payout Receipts: the issuer's signed kind:1727 receipts of an offer — one pot
// receipt splitting the reward (pay tags per identity, n tags per counted note), or for a per_note offer one series
// of parts per period (period, part, final, cap_applied) whose amounts spend the cap in list order — their malformed
// rules, the audits with every finding (provably false variants, unverified, omission, late, equivocation), and the
// payments: every payment is a NIP-57 zap whose request has one canonical serialization (CanonicalZapRequest), is
// paid only against an invoice that matches it exactly (CheckInvoice; a payout also only when a reader would read its
// receipt, CheckPayoutInvoice, at the first lightning destination of its payee, PayoutDestination) and counts only
// once the payee's own wallet
// confirms it (Received), its LNURL-pay callback an https URL (CheckCallback) called through the payer's dial guard
// (snp03.PayerClient); a payout names what it settles (settles tags, a range among them), the issuer planning it from
// its own wallet's payments, never from zap receipts (Sent, PlanSettles, PlanLnPeriods); readers judge the payments in
// payment order, each by its one counting zap receipt (ReadZapReceipt, PaidZap, JudgePayouts, JudgeLnPayouts),
// signed by the payee's LNURL server key the ledger holds. No message carries an invoice.
package snp05
