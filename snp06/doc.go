// Package snp06 implements SNP-06, Mining Providers: the order a customer sends a provider (and how a provider
// validates it against its SNP-03 announcement), the 202/400/402/200 answers, the cost cap of an order, the quote
// rules, the NIP-98 requests, and the customer's delivery checks.
//
// The provider's announcement (SNP-03 kind:31724) is read by package snp03; this package takes its terms as plain
// values (Terms).
package snp06
