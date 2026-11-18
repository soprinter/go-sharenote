// Package snp08 implements SNP-08, Ask: an owner telling its own mining rig what to mine.
//
// It provides the three rumors — the ask (kind 1728), the status (kind 1729), and the report request and report
// (kind 1730) — with build, parse and validate; the rig's state machine (Apply for one ask's versions, and Rig, the
// queue engine equivalent to the reference model snps/vectors/ref/ask.py); and NIP-59 gift wrap helpers over nmilat's
// nip59 that enforce SNP-08's rule that a seal's author is its rumor's author, with a keys.Sealer (a key that may keep
// its secret, such as a keyring or a NIP-46 signer) or a plain secret key.
//
// Reports are read in a Scope: an owner's (the whole rig, work, queue, its own running ask's d) or a guest's — a key
// with a live connection on a stratum listed under the rig's key (SNP-04), which may request reports but never ask:
// only its own workers, balances in sharenote.types.v1 units and blocks. Authorize, Subscriptions and RigView are
// the rig's side; ParseReport applies the extension rule (unknown tags and values skipped, kept in Report.Skipped).
// A block no note carries is a signed kind:1732 found event (Found, VerifyFound): its header must hash to its block
// and clear its own bits, directly or through its AuxPoW (ParseAuxPoW, AuxPoW.Link).
package snp08
