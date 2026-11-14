package snp06

import (
	"errors"
	"math/big"
	"time"

	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// Order statuses.
const (
	StatusMining = "mining"
	StatusDone   = "done"
	StatusFailed = "failed"
)

// MinReadable is how long a finished order must stay readable, at least.
const MinReadable = 30 * 24 * time.Hour

// ValidID reports whether s is an order or quote id: 1 to 64 characters of A–Z a–z 0–9 _ -.
func ValidID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !idChar(s[i]) {
			return false
		}
	}
	return true
}

func idChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// Accepted is the `202` answer.
type Accepted struct {
	Order string `json:"order"`
}

// PaymentDue is the `402` answer: at least amount, unit and quote, and expires when the quote can expire.
type PaymentDue struct {
	Amount  string `json:"amount"`
	Unit    string `json:"unit"`
	Quote   string `json:"quote"`
	Expires *int64 `json:"expires,omitempty"`
}

// OrderStatus is the `200` answer of `GET <url>/orders/<id>`: the order's fields, its status, every note mined so
// far in delivery order, and an error when failed.
type OrderStatus struct {
	Order
	Status string   `json:"status"`
	Notes  []string `json:"notes"`
	Error  string   `json:"error,omitempty"`
}

// Errors of the customer's checks of a `402`.
var (
	ErrQuoteForm    = errors.New("snp06: 402 is not an amount, unit and quote")
	ErrQuoteUnit    = errors.New("snp06: 402 asks in another unit than the announced price")
	ErrQuoteOverCap = errors.New("snp06: 402 asks more than the announced cap")
	ErrQuoteExpired = errors.New("snp06: quote is close to or past its expires")
)

// CheckPaymentDue is the customer's check before paying a `402` (SNP-06 §Paying step 5): a well-formed answer, in
// the announced unit and at most the announced cap when the terms price the order's algorithm, and not expiring
// within margin of now. A customer SHOULD NOT pay when it fails.
func CheckPaymentDue(p *PaymentDue, t Terms, o *Order, now time.Time, margin time.Duration) error {
	if !evt.IsDecimal(p.Amount) || p.Unit == "" || !ValidID(p.Quote) {
		return ErrQuoteForm
	}
	if ceiling, unit, ok := t.Cap(o); ok {
		if p.Unit != unit {
			return ErrQuoteUnit
		}
		amount, _ := new(big.Int).SetString(p.Amount, 10)
		if amount.Cmp(ceiling) > 0 {
			return ErrQuoteOverCap
		}
	}
	if p.Expires != nil && !now.Add(margin).Before(time.Unix(*p.Expires, 0)) {
		return ErrQuoteExpired
	}
	return nil
}
