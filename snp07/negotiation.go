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
