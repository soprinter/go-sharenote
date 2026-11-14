// Package snp02 implements SNP-02, the Z-Chain: merged notes whose work is a parent chain's proof of work.
//
// Importing it registers the `sha256d-aux` and `scrypt-aux` algorithms in the SNP-01 registry, so snp01.Verify
// evaluates merged notes (SNP-02 §Verification checks 1–4 replace SNP-01 check 5). It also provides what a miner
// needs to build them: the z-chain header and hash, the slot of chain id 0x534E, aux merkle trees and branches, the
// 44-byte commitment, coinbase parsing, the parent header, and the proof layout carried in the record's nonce.
package snp02
