// Package snp09 implements SNP-09, Access Paid in Work: the Sharenote-Price header, the payment binding
// SHA-256(origin) ‖ epoch, the Sharenote payment header, the keyed caller proof (Sharenote-Auth), the service checks
// 1–10 as a reusable Verifier over a SpentSet, epochs with their recovery rule, sessions, and the MCP 402 error.
package snp09
