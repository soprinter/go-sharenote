package snp07

import (
	"errors"

	"github.com/soprinter/go-sharenote/v2/types"
)

// errorCodes maps every error this package returns to its stable code (SNP-07 §Error codes, P3F3-8), in the order
// errors.Is is tried: a wrapping error before the one it wraps. The codes are append-only; the vectors' error,
// valid and names values are these codes.
var errorCodes = []struct {
	code string
	err  error
}{
	// Client check 1 (well-formed) and the template decoding.
	{"id", ErrID}, {"token", ErrToken}, {"prev-block", ErrPrevBlock}, {"branch-hash", ErrBranchHash},
	{"branch-length", ErrBranchLength}, {"extranonce-size", ErrExtranonce}, {"aux-header", ErrAuxHeader},
	{"no-tree", ErrNoTree}, {"chain-name", ErrChainName}, {"aux-duplicate", ErrAuxDuplicate},
	{"too-many", ErrTooMany},
	{"no-target", ErrNoTarget}, {"coinbase", ErrCoinbase}, {"coinbase-shape", ErrCoinbaseShape},
	{"height-push", ErrHeightPush}, {"commit-place", ErrCommitPlace}, {"extranonce-place", ErrExtranonceIn},
	{"script-sig", ErrScriptSig},
	// Delivery errors: the client reopens the stream (Reopens).
	{"unknown-case", ErrUnknownCase}, {"unknown-base", ErrUnknownBase}, {"unknown-ref", ErrUnknownRef},
	{"first-not-full", ErrFirstNotFull}, {"delta-chain", ErrDeltaChain}, {"stream-chains", ErrStreamChains},
	{"features", ErrFeatures}, {"repeat", ErrRepeat}, {"heartbeat", ErrHeartbeat},
	// Stale streams (Freshness, Lateness).
	{"stream-silent", ErrStreamSilent}, {"stream-owed", ErrStreamOwed}, {"tip-age", ErrTipAge},
	{"stream-unproven", ErrStreamUnproven}, {"template-late", ErrTemplateLate},
	// Client check 2 (one tree).
	{"marker", ErrMarker}, {"marker-edge", ErrMarkerEdge}, {"tree-size", ErrTreeSize}, {"slot", ErrSlot},
	{"aux-slot", ErrAuxSlot}, {"aux-branch", ErrAuxBranch},
	// Client check 3 (version).
	{"version", ErrVersion}, {"parent-chain", ErrParentChain}, {"aux-chain", ErrAuxChain}, {"fee-terms", ErrFeeTerms},
	{"no-payout", ErrNoPayout}, {"group", types.ErrGroupAlgorithm},
	// Client check 4 (outputs).
	{"value", ErrValue}, {"no-outputs", ErrNoOutputs}, {"payee", ErrPayee}, {"fee", ErrFee},
	{"fee-script", ErrFeeScript}, {"extra-output", ErrExtraOutput}, {"zero-output", ErrZeroOutput},
	{"under-claimed", ErrUnderClaimed},
	// Client checks 5–7.
	{"aux-scheme", ErrAuxScheme}, {"aux-merkle", ErrAuxMerkle}, {"mask", ErrMask}, {"stale", ErrStale},
	{"height", ErrHeight}, {"event-shape", ErrEventShape},
	// Building a job.
	{"version-mask", ErrVersionMask}, {"aux-root-marker", ErrAuxRootMarker}, {"extranonce-marker", ErrExtranonceMarker},
	{"bits-target", ErrBitsTarget}, {"time-roll", ErrTimeRoll}, {"delta-parent", ErrDeltaParent},
	// Receipts: valid (VerifyReceipt), then naming the submission (ReceiptNames).
	{"receipt-shape", ErrReceiptShape}, {"receipt-sig", ErrReceiptSig}, {"receipt-key", ErrReceiptKey},
	{"receipt-version", ErrReceiptVersion}, {"receipt-other", ErrReceiptOther}, {"receipt-time", ErrReceiptTime},
	{"false-refusal", ErrFalseRefusal}, {"checked-template", ErrCheckedTemplate},
	// Status and payment receipts: counting (StatusNames, PaymentNames).
	{"status-other", ErrStatusOther}, {"status-time", ErrStatusTime}, {"payment-other", ErrPaymentOther},
	// A block row's claim (VerifyBlockRow).
	{"row-claim", ErrRowClaim},
	// JCS (signed exports).
	{"jcs-number", ErrJCSNumber},
	// Block reports.
	{"claim-version", ErrClaimVersion}, {"report-claim", ErrReportClaim}, {"report", ErrReport},
	// Auth replay memory.
	{"key-quota", ErrKeyQuota}, {"nearly-full", ErrMemoryNearlyFull},
	// Crediting.
	{"cap-range", ErrCapRange}, {"overflow", ErrOverflow}, {"duplicate", ErrDuplicate},
	{"payment-horizon", ErrPaymentHorizon}, {"unmappable", ErrUnmappable}, {"received", ErrReceived},
	// Adjustments and access zaps.
	{"adjust-body", ErrAdjustBody}, {"adjust-event", ErrAdjustEvent}, {"adjust-signer", ErrAdjustSigner},
	{"access-zap", ErrAccessZap},
	// Transfer requests (V1-XFER).
	{"transfer-request", ErrTransferRequest}, {"transfer-time", ErrTransferTime},
}

// ErrorCode returns the stable code of an error this package returned ("" for nil or an error it did not return):
// a UI keys its text by it (P3F3-8). A refusal (*Refusal) gives its wire code. The order of errors.Is is the
// package's, so a caller never re-derives it: a report error naming an unknown receipt tag is receipt-version, one
// whose claims are all of a newer version claim-version, one whose receipt does not back a claim report-claim.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	for _, c := range errorCodes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return ""
}
