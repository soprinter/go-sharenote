// Package snp03 implements SNP-03, Announcement: the addressable events a key publishes to say what it offers around
// Sharenotes and how to pay it — Provider (kind 31724, SNP-06), NSP (kind 31725, SNP-07) and Pay (kind 31726).
//
// Each announcement type has an Event method (the unsigned event, tags in the spec's order), Build (signed and
// re-validated) and a Parse function that checks the signature and every tag rule, returning an *Error naming the
// rule that failed first.
package snp03
