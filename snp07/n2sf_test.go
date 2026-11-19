package snp07_test

import (
	"context"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// recording signs with s and keeps each event it signed.
type recording struct {
	s      nip98.EventSigner
	events []nip01.Event
}

func (r *recording) Sign(ctx context.Context, ev *nip01.Event) error {
	err := r.s.Sign(ctx, ev)
	r.events = append(r.events, *ev)
	return err
}

// N2SF-13 (SNPS-0042): an auth event's id covers created_at in whole seconds, so two identical calls in one second
// would be one event and the second answered auth-replayed. The client signs an identical call one second past the
// earlier one: a resubmission (byte-identical, SNP-07 §Blocks) and a stream reopened at once both authenticate.
func TestIdenticalCallsAuthenticate(t *testing.T) {
	now := nowT()
	conn, srv := serve(t, now)
	signer, _ := clientKey(t)
	c := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Now: func() time.Time { return now }} // a clock that never moves
	ctx := context.Background()
	for i := range 3 {
		if _, err := c.ChainInfo(ctx, &snp07v1.ChainInfoRequest{WithEvents: true}); err != nil {
			t.Fatal("identical ChainInfo", i, err)
		}
		if _, r := (<-srv.auth).Verify(); r != nil {
			t.Fatal(r)
		}
	}
	sub := honest(t).Mine().Submission
	for i := range 3 {
		if res, err := c.SubmitBlock(ctx, sub); err != nil || res.AuthError != nil {
			t.Fatal("a byte-identical resubmission", i, res, err)
		}
		<-srv.auth
	}
	for i := range 2 {
		st, err := c.ChainEvents(ctx, &snp07v1.ChainEventsRequest{Group: "g"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Recv(); err != nil {
			t.Fatal("an identical reopen", i, err)
		}
		<-srv.auth
	}
	// A different call in the same second is not pushed: it keeps the clock's second (no drift from other calls).
	rec := &recording{s: signer}
	other := &snp07.Client{Conn: conn, Signer: rec, EndpointURL: endpoint, Now: func() time.Time { return now }}
	for i := range 3 {
		if _, err := other.ChainInfo(ctx, &snp07v1.ChainInfoRequest{Chains: []string{string(rune('a' + i))}}); err != nil {
			t.Fatal(err)
		}
		<-srv.auth
		if at := rec.events[i].CreatedAt; int64(at) != now.Unix() {
			t.Fatal("a distinct call signed off the clock:", at, now.Unix())
		}
	}
}

// Attack (a client that resubmits as fast as it can, the resubmit rule's backoff ignored): the created_at an identical
// call is pushed to grows by one second a call, and the NSP's clock window bounds it — the 61st identical call in one
// frozen second is clock-skew, never a replayed id accepted twice.
func TestIdenticalCallsBounded(t *testing.T) {
	now := nowT()
	conn, srv := serve(t, now)
	signer, _ := clientKey(t)
	c := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Now: func() time.Time { return now }}
	ctx := context.Background()
	rec := &recording{s: signer}
	c.Signer = rec
	seen := map[string]bool{}
	for i := 0; ; i++ {
		_, err := c.ChainInfo(ctx, &snp07v1.ChainInfoRequest{})
		if err != nil {
			r, _ := snp07.ParseRefusal(err)
			if r == nil || i <= 60 || r.Code != snp07.CodeAuthInvalid && r.Code != snp07.CodeRateLimited {
				t.Fatal(i, r, err)
			}
			return
		}
		<-srv.auth
		id := rec.events[len(rec.events)-1].ID
		if seen[id] {
			t.Fatal("one event id accepted twice", i)
		}
		seen[id] = true
	}
}
