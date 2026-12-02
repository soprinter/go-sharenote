package snp03

import (
	"slices"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// KindDeletion is the NIP-09 deletion request kind.
const KindDeletion = 5

// ErrWithdrawalAddress is returned by Withdrawal.Build for an address that is not an announcement of the signing
// key: a deletion withdraws only its own author's announcements.
var ErrWithdrawalAddress = &Error{Rule: "a withdrawal names announcements of its own key"}

// Withdrawal is a NIP-09 deletion read as SNP-03 §Withdrawal: it withdraws every version of each of its addresses
// whose created_at is at most its own.
type Withdrawal struct {
	PubKey    string    // set by Parse; Build signs with the key it is given
	Addresses []Address // announcements of PubKey, from its a tags
	Content   string    // a reason, or empty
	CreatedAt uint64
}

// IsAnnouncementKind reports whether kind is one of the SNP-03 announcement kinds.
func IsAnnouncementKind(kind int) bool {
	return kind == KindProvider || kind == KindNSP || kind == KindPay
}

// Event returns the unsigned deletion: an a tag per address, then a k tag per kind they name (NIP-09).
func (w *Withdrawal) Event() nip01.Event {
	tags := [][]string{}
	var kinds []int
	for _, a := range w.Addresses {
		tags = append(tags, []string{"a", a.String()})
		if !slices.Contains(kinds, a.Kind) {
			kinds = append(kinds, a.Kind)
		}
	}
	for _, k := range kinds {
		tags = append(tags, []string{"k", strconv.Itoa(k)})
	}
	return nip01.Event{Kind: KindDeletion, CreatedAt: w.CreatedAt, Tags: tags, Content: w.Content}
}

// Build signs the deletion. Every address must be an announcement of the signing key, and there must be one.
func (w *Withdrawal) Build(secretKey string) (nip01.Event, error) {
	pub, err := utils.GetPublicKey(secretKey)
	if err != nil {
		return nip01.Event{}, err
	}
	if len(w.Addresses) == 0 {
		return nip01.Event{}, fail(ErrWithdrawalAddress, "no address")
	}
	for _, a := range w.Addresses {
		if a.PubKey != pub || !IsAnnouncementKind(a.Kind) {
			return nip01.Event{}, fail(ErrWithdrawalAddress, "%s", a)
		}
	}
	ev := w.Event()
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, err
	}
	return ev, nil
}

// ParseWithdrawal reads a kind:5 event with a valid signature as a withdrawal. Its Addresses are those of its a
// tags that name an announcement of its own key; any other tag, and an a tag naming anything else, withdraws
// nothing (so Addresses may be empty).
func ParseWithdrawal(ev *nip01.Event) (Withdrawal, error) {
	if ev.Kind != KindDeletion {
		return Withdrawal{}, fail(ErrKind, "kind %d, want %d", ev.Kind, KindDeletion)
	}
	if evt.CheckCreatedAt(ev) != nil {
		return Withdrawal{}, fail(ErrCreatedAt, "created_at %d", ev.CreatedAt)
	}
	if err := evt.CheckSigned(ev); err != nil {
		return Withdrawal{}, fail(ErrSignature, "%v", err)
	}
	w := Withdrawal{PubKey: ev.PubKey, Content: ev.Content, CreatedAt: ev.CreatedAt}
	for _, t := range evt.All(ev, "a") {
		if len(t) < 2 {
			continue
		}
		a, err := ParseAddress(t[1])
		if err != nil || a.PubKey != ev.PubKey || !IsAnnouncementKind(a.Kind) || slices.Contains(w.Addresses, a) {
			continue
		}
		w.Addresses = append(w.Addresses, a)
	}
	return w, nil
}

// Withdraws reports whether w withdraws the version of address a created at createdAt.
func (w *Withdrawal) Withdraws(a Address, createdAt uint64) bool {
	return createdAt <= w.CreatedAt && slices.Contains(w.Addresses, a)
}

// Withdrawn reports whether any of deletions withdraws the announcement ev (SNP-03 §Withdrawal). A deletion that is
// not a validly signed kind:5 event is ignored.
func Withdrawn(ev *nip01.Event, deletions []nip01.Event) bool {
	a := AddressOf(ev)
	for i := range deletions {
		if w, err := ParseWithdrawal(&deletions[i]); err == nil && w.Withdraws(a, ev.CreatedAt) {
			return true
		}
	}
	return false
}

// Live reports whether a client still lists the announcement ev at now: neither withdrawn by any of deletions nor
// expired. An announcement with a malformed expiration is broken, so not live; the rest of ev is not checked (parse
// it with ParseProvider, ParseNSP or ParsePay).
func Live(ev *nip01.Event, deletions []nip01.Event, now uint64) bool {
	at, has, err := Expiration(ev)
	return err == nil && !expired(at, has, now) && !Withdrawn(ev, deletions)
}
