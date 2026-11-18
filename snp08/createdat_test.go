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
	for _, scope := range []Scope{ScopeOwner, ScopeGuest} {
		if _, err := ParseReport(r(KindReport), scope); !errors.Is(err, ErrCreatedAt) {
			t.Fatal("report", scope, err)
		}
	}
	// A guest's report at the bound parses; one past it does not.
	ok := report(guestTags())
	ok.CreatedAt = 1<<53 - 1
	if _, err := ParseReport(ok, ScopeGuest); err != nil {
		t.Fatal(err)
	}
	ok.CreatedAt = 1 << 53
	if _, err := ParseReport(ok, ScopeGuest); !errors.Is(err, ErrCreatedAt) {
		t.Fatal(err)
	}
	// The found event: at 2^53 − 1 it verifies, at 2^53 it is refused before its signature is read.
	f := parentFound(t, true)
	f.CreatedAt = 1<<53 - 1
	ev := signed(t, f)
	if _, err := VerifyFound(&ev, reg); err != nil {
		t.Fatal(err)
	}
	f.CreatedAt = 1 << 53
	ev = signed(t, f)
	if _, err := VerifyFound(&ev, reg); !errors.Is(err, ErrCreatedAt) || FoundErrorCode(err) != "created-at-range" {
		t.Fatal(err)
	}
	if _, err := ParseReportRequest(r(KindReport), 0); !errors.Is(err, ErrCreatedAt) {
		t.Fatal("report request", err)
	}
}
