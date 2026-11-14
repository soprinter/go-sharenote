// Package snp06 implements SNP-06, Mining Providers, over relays: a customer orders notes from a provider, the
// provider quotes the order with a BOLT11 invoice, mines it once paid and delivers the notes, and the customer
// checks every note.
//
// It provides the three rumors — the order (kind 1724), the quote (kind 1725) and the status (kind 1731) — with
// build, parse and validate; the cost cap of an order and the customer's quote check on the invoice amount
// (CheckQuote); the provider's pure decision for one received order (Decide) and its order book (Provider); the
// customer's view of one order (Customer); and the delivery checks (Checker). The rumors travel as NIP-59 gift
// wraps to the recipient's kind:10050 inbox relays: wrap and unwrap them with snp08.WrapWith and snp08.UnwrapWith,
// which drop a message whose seal author is not its rumor's.
//
// The provider's announcement (SNP-03 kind:31724) is read by package snp03; TermsOf turns it into Terms.
package snp06
