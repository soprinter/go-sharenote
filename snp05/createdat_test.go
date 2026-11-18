package snp05

import (
	"errors"
	"math/big"
	"testing"
)

// JS-1: a receipt part or a zap request whose created_at is above 2^53 − 1 is refused (created-at-range).
func TestCreatedAtRange(t *testing.T) {
	o, _ := perNoteOffer(t, "10000")
	_, ev, _ := buildPart(t, o, 0, 1, true, new(big.Int), nil)
	ev.CreatedAt = 1 << 53
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	var me *MalformedError
	if _, err := ParseReceipt(&ev, o); !errors.As(err, &me) {
		t.Fatal(err)
	}
	zr := zapReq(t, nil, "")
	zr.CreatedAt = 1 << 53
	if err := zr.Sign(sk(aliceK)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZapRequest(&zr); !errors.Is(err, ErrZapCreatedAt) {
		t.Fatal(err)
	}
	zr.CreatedAt = 1<<53 - 1
	if err := zr.Sign(sk(aliceK)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZapRequest(&zr); err != nil {
		t.Fatal(err)
	}
}
