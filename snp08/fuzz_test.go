package snp08

import (
	"encoding/json"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

func fuzzEvent(f *testing.F, kind int, seeds []nostr.Tags, check func(t *testing.T, ev *nostr.Event)) {
	for _, s := range seeds {
		b, _ := json.Marshal(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var tags nostr.Tags
		if json.Unmarshal(b, &tags) != nil {
			return
		}
		ev := nostr.Event{Kind: kind, PubKey: alice, CreatedAt: 1, Tags: tags}
		check(t, &ev)
	})
}

func FuzzParseAsk(f *testing.F) {
	fuzzEvent(f, KindAsk, []nostr.Tags{baseTags(dA, 100), append(baseTags(dA, 100), nostr.Tag{"want", "13z00"}, nostr.Tag{"priority", "-1"})}, func(t *testing.T, ev *nostr.Event) {
		a, err := ParseAsk(ev)
		if err != nil {
			return
		}
		r := a.Rumor()
		b, err := ParseAsk(&r)
		if err != nil || b.D != a.D || b.Expiration != a.Expiration || b.Priority != a.Priority || len(b.Relays) != len(a.Relays) {
			t.Fatalf("round trip: %v", err)
		}
		c := cfg()
		Apply(&c, nil, ev, 0, 0)
	})
}

func FuzzParseStatus(f *testing.F) {
	fuzzEvent(f, KindStatus, []nostr.Tags{{{"d", dA}, {"e", dA}, {"state", "queued"}, {"g", "x"}, {"z", "1z00"}, {"queue", "1"}}}, func(_ *testing.T, ev *nostr.Event) {
		_, _ = ParseStatus(ev)
	})
}

func FuzzParseReport(f *testing.F) {
	fuzzEvent(f, KindReport, []nostr.Tags{{{"e", dA}, {"workers", "0"}, {"mining", "usual"}, {"queue", "0"}}, {{"expiration", "100"}, {"every", "60"}}}, func(_ *testing.T, ev *nostr.Event) {
		_, _ = ParseReport(ev)
		_, _ = ParseReportRequest(ev, 0)
	})
}
