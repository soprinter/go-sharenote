package snp09

import (
	"context"
	"time"
)

// Sessions issues and checks Sharenote-Session tokens for a service whose price carries `session`.
type Sessions interface {
	// Valid reports whether token is a live session at now.
	Valid(ctx context.Context, token string, now time.Time) (bool, error)
	// Issue starts a session of length d and returns its token, an opaque string of visible ASCII.
	Issue(ctx context.Context, now time.Time, d time.Duration) (string, error)
}

// ValidToken reports whether s is an opaque string of visible ASCII (0x21–0x7E), non-empty.
func ValidToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Charge is the outcome of a charged call: the payment, when notes were spent, and the session token to return in
// Sharenote-Session, when one was issued.
type Charge struct {
	Payment *Payment
	Session string
	// Covered is true when a valid session token paid the call; its notes, if any, were ignored, not spent.
	Covered bool
}

// Charge applies SNP-09 §Sessions around Pay. Without `session` in the offer, it is Pay. With it, a valid token
// covers the call and its notes are ignored; with an expired, unknown or absent token, notes go through the service
// checks and a successful payment issues a token, while a call without notes is refused with `session`. An offer
// whose session is above MaxSession gives ErrPriceField. A nil offer is a service with no price (ErrNoPrice): a valid
// token of s still covers the call; any other call gives ErrNoPrice, and its notes are not spent.
func (v *Verifier) Charge(ctx context.Context, o *Offer, w Window, c *Call, token string, s Sessions, now time.Time) (*Charge, error) {
	if o == nil {
		if s != nil && token != "" {
			if ok, err := s.Valid(ctx, token, now); err != nil {
				return nil, err
			} else if ok {
				return &Charge{Covered: true}, nil
			}
		}
		return nil, ErrNoPrice
	}
	if o.Session > MaxSession {
		return nil, ErrPriceField
	}
	if o.Session == 0 || s == nil {
		p, err := v.Pay(ctx, o, w, c, now)
		if err != nil {
			return nil, err
		}
		return &Charge{Payment: p}, nil
	}
	if token != "" {
		ok, err := s.Valid(ctx, token, now)
		if err != nil {
			return nil, err
		}
		if ok {
			return &Charge{Covered: true}, nil
		}
	}
	if len(c.Notes) == 0 {
		return nil, refuse(ReasonSession, 0, nil)
	}
	p, err := v.Pay(ctx, o, w, c, now)
	if err != nil {
		return nil, err
	}
	tok, err := s.Issue(ctx, now, time.Duration(o.Session)*time.Second)
	if err != nil {
		return nil, err
	}
	return &Charge{Payment: p, Session: tok}, nil
}
