package snp07

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// TransferURLPrefix opens a transfer request's u tag: u = TransferURLPrefix + the announcer's pubkey, 64 hex.
const TransferURLPrefix = "snp07-transfer:"

// The transfer request's window around the operator's clock: at most TransferMaxAge old, at most TransferMaxAhead
// ahead (SNP-07 §Crediting, transfer request).
const (
	TransferMaxAge   = 7 * 24 * time.Hour
	TransferMaxAhead = 10 * time.Minute
)

// Transfer request errors.
var (
	ErrTransferRequest = errors.New("snp07: transfer request not a valid kind:27235 (u snp07-transfer:<announcer>, method POST, one p = the new key, payload = SHA-256 of it)")
	ErrTransferTime    = errors.New("snp07: transfer request created_at outside [now − 7 d, now + 10 min]")
)

// TransferRequest is a verified transfer request: the signer's key (the key whose paid time moves), the new key,
// the announcer, the request's event id (the transfer id) and its created_at.
type TransferRequest struct {
	From, To  [32]byte
	Announcer string
	ID        string
	CreatedAt time.Time
}

// NewTransferRequestEvent returns the unsigned kind:27235 transfer request: u = snp07-transfer:<announcer>, method
// POST, p = the new key, payload = SHA-256 of its 32 bytes. The current (old) key signs it.
func NewTransferRequestEvent(to [32]byte, announcer string, createdAt time.Time) *nip01.Event {
	ev := nip98.NewEvent(nip98.Request{URL: TransferURLPrefix + announcer, Method: "POST", Body: to[:]}, createdAt)
	ev.Tags = append(ev.Tags, []string{"p", hex.EncodeToString(to[:])})
	return ev
}

// VerifyTransferRequest checks a transfer request for announcer at now and returns it: a kind:27235 signed as SNP-01
// reads it, u = snp07-transfer:<announcer>, one method POST, one p (64 lowercase hex, not the signer) and one
// payload = SHA-256 of p's 32 bytes, created_at within [now − 7 d, now + 10 min].
func VerifyTransferRequest(ev *nip01.Event, announcer string, now time.Time) (*TransferRequest, error) {
	if ev.Kind != nip98.KindHTTPAuth || evt.CheckSigned(ev) != nil || ev.Content != "" {
		return nil, ErrTransferRequest
	}
	var u, method, payload, p []string
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "u":
			u = append(u, t[1])
		case "method":
			method = append(method, t[1])
		case "payload":
			payload = append(payload, t[1])
		case "p":
			p = append(p, t[1])
		}
	}
	if len(u) != 1 || u[0] != TransferURLPrefix+announcer || len(method) != 1 || method[0] != "POST" ||
		len(payload) != 1 || len(p) != 1 || !lowerHex32(p[0]) || p[0] == ev.PubKey {
		return nil, ErrTransferRequest
	}
	to, _ := hex.DecodeString(p[0])
	sum := sha256.Sum256(to)
	if payload[0] != hex.EncodeToString(sum[:]) {
		return nil, ErrTransferRequest
	}
	at := time.Unix(int64(ev.CreatedAt), 0)
	now = time.Unix(now.Unix(), 0) // whole seconds, as created_at is (and as the js and py SDKs compare)
	if at.Before(now.Add(-TransferMaxAge)) || at.After(now.Add(TransferMaxAhead)) {
		return nil, ErrTransferTime
	}
	r := &TransferRequest{Announcer: announcer, ID: ev.ID, CreatedAt: at}
	from, _ := hex.DecodeString(ev.PubKey)
	copy(r.From[:], from)
	copy(r.To[:], to)
	return r, nil
}

func lowerHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
