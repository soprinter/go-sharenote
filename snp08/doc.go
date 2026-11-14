// Package snp08 implements SNP-08, Ask: an owner telling its own mining rig what to mine.
//
// It provides the three rumors — the ask (kind 1728), the status (kind 1729), and the report request and report
// (kind 1730) — with build, parse and validate; the rig's state machine (Apply for one ask's versions, and Rig, the
// queue engine equivalent to the reference model snps/vectors/ref/ask.py); and NIP-59 gift wrap helpers over nmilat's
// nip59 that enforce SNP-08's rule that a seal's author is its rumor's author, with a keys.Sealer (a key that may keep
// its secret, such as a keyring or a NIP-46 signer) or a plain secret key.
package snp08
