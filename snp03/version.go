package snp03

import (
	"errors"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// ErrNoVersion is returned by Current when the events hold no version of the address.
var ErrNoVersion = errors.New("snp03: no version at the address")

// IsVersion reports whether ev is a version of the announcement at a (SNP-03 §Common rules): an event of a's kind, by
// a's author, whose first d value is a's d, and whose id and signature check. Any other event — a forged one above
// all — is not a version, so it can neither replace nor void the announcement.
func IsVersion(ev *nip01.Event, a Address) bool {
	return AddressOf(ev) == a && evt.CheckSigned(ev) == nil
}

// Newest returns the version that is the announcement at a: of the versions among events (IsVersion), the one with
// the greatest created_at, then the lowest id. ok is false when events hold none. The newest is the announcement
// whether or not it is valid: see Current.
func Newest(events []nip01.Event, a Address) (newest nip01.Event, ok bool) {
	for i := range events {
		ev := &events[i]
		if !IsVersion(ev, a) {
			continue
		}
		if !ok || ev.CreatedAt > newest.CreatedAt || (ev.CreatedAt == newest.CreatedAt && ev.ID < newest.ID) {
			newest, ok = *ev, true
		}
	}
	return newest, ok
}

// Current returns the announcement at a, the Newest version, with a nil error only when it is valid (Validate).
// When the newest version breaks a rule of its kind the address has no valid announcement: the error is that rule,
// and no older version is used in its place. ErrNoVersion means events hold no version of a. Withdrawal and
// expiration are separate checks (Live).
func Current(events []nip01.Event, a Address) (nip01.Event, error) {
	ev, ok := Newest(events, a)
	if !ok {
		return nip01.Event{}, ErrNoVersion
	}
	if err := Validate(&ev); err != nil {
		return ev, err
	}
	return ev, nil
}

// Validate checks ev as an announcement of its kind: ParseProvider, ParseNSP or ParsePay. Another kind is ErrKind.
func Validate(ev *nip01.Event) error {
	var err error
	switch ev.Kind {
	case KindProvider:
		_, err = ParseProvider(ev)
	case KindNSP:
		_, err = ParseNSP(ev)
	case KindPay:
		_, err = ParsePay(ev)
	default:
		err = fail(ErrKind, "kind %d is not an announcement", ev.Kind)
	}
	return err
}
