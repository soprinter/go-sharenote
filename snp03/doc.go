// Package snp03 implements SNP-03, Announcement: the addressable events a key publishes to say what it offers around
// Sharenotes and how to pay it — Provider (kind 31724, SNP-06), NSP (kind 31725, SNP-07) and Pay (kind 31726).
//
// Each announcement type has an Event method (the unsigned event, tags in the spec's order), Build (signed and
// re-validated) and a Parse function that checks the signature and every tag rule, returning an *Error naming the
// rule that failed first. An NSP announcement's content is NspTerms (proto snp03/proto, generated in snp03v1) in
// protojson, read strictly by scope (an unknown inside NspTerms itself invalidates the version, one inside a group or
// payment entry is kept for AutoAccept); Usable decides a group for a Reader (registry, known capabilities), unset
// meaning unknown; versions are ordered by Newer, group ids are unique per announcer (CheckGroupID), and AutoAccept
// decides whether a new version applies to a client's group without asking. Each announcement may carry an expiration (Expired reports it); a Withdrawal is the NIP-09
// deletion that withdraws announcements (ParseWithdrawal, Withdrawal.Build), and Live tells whether a client still
// lists an announcement against the deletions it holds.
package snp03
