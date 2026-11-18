package snp07

import (
	"slices"
	"strings"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// Reaction is what a reader does with a value outside the v1 set it meets (SNP-07 §Negotiation).
type Reaction string

// The reactions of the negotiation table.
const (
	ReactReopen   Reaction = "reopen"  // discard the template and reopen the stream (ReopenBudget)
	ReactMineOn   Reaction = "mine-on" // mine on without that chain
	ReactUnknown  Reaction = "show-unknown"
	ReactIgnore   Reaction = "ignore"
	ReactFault    Reaction = "fault"
	ReactAccepted Reaction = "accept" // a known value
)

// ReopenWindow and ReopenLimit: more than ReopenLimit reopens for unknown values within ReopenWindow make the
// endpoint a fault.
const (
	ReopenWindow = 10 * time.Minute
	ReopenLimit  = 3
)

// ReopenBudget counts a stream's reopens for unknown values.
type ReopenBudget struct{ at []time.Time }

// Reopen records a reopen at now and reports whether the endpoint is now a fault.
func (b *ReopenBudget) Reopen(now time.Time) bool {
	b.at = slices.DeleteFunc(b.at, func(t time.Time) bool { return now.Sub(t) >= ReopenWindow })
	b.at = append(b.at, now)
	return len(b.at) > ReopenLimit
}

// OmittedReaction is the reaction to an Omitted entry: a code or reason outside the v1 set is read as "mine on
// without that chain" — as is every Omitted entry, known or not.
func OmittedReaction(o Omitted) Reaction {
	if slices.Contains(OmittedCodes, o.Code) && slices.Contains(OmittedReasons, o.Reason) {
		return ReactAccepted
	}
	return ReactMineOn
}

// StateName is a state's name in text and tags: the enum name without its prefix, in lowercase; "unknown" for a
// value outside the v1 set (shown as unknown, the stream followed on).
func StateName(s snp07v1.State) string {
	if s <= snp07v1.State_STATE_UNSPECIFIED || s > snp07v1.State_STATE_ORPHANED {
		return "unknown"
	}
	return strings.ToLower(strings.TrimPrefix(s.String(), "STATE_"))
}

// EventKindReaction is the reaction to a ChainEvent kind: an unknown one is ignored.
func EventKindReaction(k snp07v1.ChainEvent_Kind) Reaction {
	if k == snp07v1.ChainEvent_KIND_CONNECTED || k == snp07v1.ChainEvent_KIND_DISCONNECTED {
		return ReactAccepted
	}
	return ReactIgnore
}

// CodeReaction is the reaction to a refusal code: an unknown one is a fault.
func CodeReaction(code string) Reaction {
	if IsV1Code(code) {
		return ReactAccepted
	}
	return ReactFault
}

// More reactions of the negotiation table (P3R1-EXT-08): the money-bearing unknowns of Account.
const (
	// ReactNeedsNewer: an entitlement case the client does not know (or none set) — show "needs a newer client";
	// no order, no auto-renew, no Renew for that group; mine only while WorkStream admits the key.
	ReactNeedsNewer Reaction = "needs-newer-client"
	// ReactNotPaid: an unknown credit source or held reason — shown as unknown, the rest kept, never counted as
	// paid time.
	ReactNotPaid Reaction = "show-unknown-not-paid"
	// ReactDisplay: an unknown credit reason — display only.
	ReactDisplay Reaction = "display-only"
)

// EntitlementReaction is the reaction to AccountInfo.entitlement: Prepaid and FeeOnlyAccess are known; unset or
// another case is ReactNeedsNewer.
func EntitlementReaction(info *snp07v1.AccountInfo) Reaction {
	switch info.GetEntitlement().(type) {
	case *snp07v1.AccountInfo_Prepaid, *snp07v1.AccountInfo_FeeOnly:
		return ReactAccepted
	}
	return ReactNeedsNewer
}

// CreditSourceReaction is the reaction to a CreditEntry's source: zap, manual and adjustment are known.
func CreditSourceReaction(c *snp07v1.CreditEntry) Reaction {
	switch c.GetSource().(type) {
	case *snp07v1.CreditEntry_Zap, *snp07v1.CreditEntry_Manual, *snp07v1.CreditEntry_Adjustment:
		return ReactAccepted
	}
	return ReactNotPaid
}

// HeldReasonReaction is the reaction to a HeldPayment's reason: the v1 values but UNSPECIFIED and the reserved
// UNMAPPABLE (never sent) are known.
func HeldReasonReaction(r snp07v1.HeldReason) Reaction {
	switch r {
	case snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED, snp07v1.HeldReason_HELD_REASON_OVER_CAP,
		snp07v1.HeldReason_HELD_REASON_NEXT_PENDING, snp07v1.HeldReason_HELD_REASON_OVERPAID:
		return ReactAccepted
	case snp07v1.HeldReason_HELD_REASON_UNSPECIFIED, snp07v1.HeldReason_HELD_REASON_UNMAPPABLE:
	}
	return ReactNotPaid
}

// The credit reasons of ManualCredit and AdjustmentCredit a v1 reader knows.
var (
	ManualReasons     = []string{"outage", "unassigned", "own", "correction"}
	AdjustmentReasons = []string{"decrease", "transfer"}
)

// CreditReasonReaction is the reaction to a manual or adjustment credit's reason: an unknown one is display only.
func CreditReasonReaction(reason string, adjustment bool) Reaction {
	known := ManualReasons
	if adjustment {
		known = AdjustmentReasons
	}
	if slices.Contains(known, reason) {
		return ReactAccepted
	}
	return ReactDisplay
}

// BlockReasonReaction is the reaction to a ChainResult or BlockState reason: a code outside ReasonCodes is shown as
// unknown, never as node text.
func BlockReasonReaction(reason string) Reaction {
	if ReasonKnown(reason) {
		return ReactAccepted
	}
	return ReactUnknown
}
