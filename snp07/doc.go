// Package snp07 implements SNP-07, Node Service Providers, for both sides of the sharenote.snp07.v1 Templates
// service (generated in package snp07v1 from proto/sharenote/snp07/v1/snp07.proto):
//
//   - delivery: a stream's Full, AuxRef and AuxDelta messages resolved into templates (Stream) and written
//     (Encoder);
//   - the client checks 1–7 (Check) with the tip rule (TipTracker), the job a client builds from a template (Job),
//     the chains a header clears (Template.Cleared) and the submission it sends (Job.Submission);
//   - the NSP's block check, separate from the note check (CheckBlock, B-5);
//   - submission receipts: canonical encoding, BIP-340 signing and validity (ReceiptBytes, SignReceipt,
//     VerifyReceipt, ReceiptNames) and the kind:1736 block report (NewBlockReport, VerifyBlockReport);
//   - access as pure functions: the order-fit rule (OrderFit), crediting (Credit: version rule with the 20-minute
//     grace and its budget, seconds and carry, cap, entitlement, held reasons), the fold of next, adjustments
//     (AdjustmentBytes, VerifyAdjustment, CheckAdjustment) and the incremental billing state digest (StateDigest);
//   - refusal codes and classes (Refusal, ClassOf, Downgrade), the negotiation reactions, and NIP-98 call
//     authentication over the exact request bytes (Client, Verifier, AuthCheck).
//
// Regenerate the Go code with `go generate ./snp07` (protoc, protoc-gen-go, protoc-gen-go-grpc).
package snp07
