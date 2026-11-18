package snp08

import (
	"errors"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// JS-1: a rumor whose created_at is above 2^53 − 1 is refused by every SNP-08 parser (created-at-range).
func TestCreatedAtRange(t *testing.T) {
	r := func(kind int) *nip01.Event { return &nip01.Event{Kind: kind, CreatedAt: 1 << 53} }
	if _, err := ParseAsk(r(KindAsk)); !errors.Is(err, ErrCreatedAt) {
		t.Fatal("ask", err)
	}
	if _, err := ParseStatus(r(KindStatus)); !errors.Is(err, ErrCreatedAt) {
		t.Fatal("status", err)
	}
	if _, err := ParseReport(r(KindReport)); !errors.Is(err, ErrCreatedAt) {
		t.Fatal("report", err)
	}
	if _, err := ParseReportRequest(r(KindReport), 0); !errors.Is(err, ErrCreatedAt) {
		t.Fatal("report request", err)
	}
}
