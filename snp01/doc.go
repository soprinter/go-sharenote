// Package snp01 implements SNP-01, Proof of Energy: the SN4U record and its verification (verdicts ATTRIBUTED,
// REJECT and SKIP, checks 1–6), the algorithm registry (sha256d, scrypt, and a hook for the SNP-02 `-aux` ids),
// exact Z-bit arithmetic (scale table, target, weight, read-back, sums and reward splits) and the unsigned
// kind:1723 note event.
//
// Everything is exact integer arithmetic: no value ever passes through a float. The verification hot path
// (ParseRecord, Verify, the registry's Work functions) works on byte slices and does not allocate.
package snp01
