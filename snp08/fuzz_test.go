package snp08

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/types"
)

func fuzzEvent(f *testing.F, kind int, seeds [][][]string, check func(t *testing.T, ev *nip01.Event)) {
	for _, s := range seeds {
		b, _ := json.Marshal(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var tags [][]string
		if json.Unmarshal(b, &tags) != nil {
			return
		}
		ev := nip01.Event{Kind: kind, PubKey: alice, CreatedAt: 1, Tags: tags}
		check(t, &ev)
	})
}

func FuzzParseAsk(f *testing.F) {
	fuzzEvent(f, KindAsk, [][][]string{baseTags(dA, 100), append(baseTags(dA, 100), []string{"want", "13z00"}, []string{"priority", "-1"})}, func(t *testing.T, ev *nip01.Event) {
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
	fuzzEvent(f, KindStatus, [][][]string{{{"d", dA}, {"e", dA}, {"state", "queued"}, {"g", "x"}, {"z", "1z00"}, {"queue", "1"}}}, func(_ *testing.T, ev *nip01.Event) {
		_, _ = ParseStatus(ev)
	})
}

// FuzzParseReport: parsing never panics; a report valid for a scope round-trips through Rumors to the same report
// (skipped tags aside), and never carries what its scope must not see.
func FuzzParseReport(f *testing.F) {
	seeds := [][][]string{
		{{"e", dA}, {"state", "mining", "5"}, {"work", "usual"}, {"queue", "0"}, {"workers", "0"}},
		{{"e", dA}, {"state", "standby", "5"}, {"workers", "1"}, {"worker", "w", "scrypt-aux", "10", "4"}, {"since", "w", "3"},
			{"shares", "w", "1", "2", "3"}, {"reject", "w", "low-diff", "2"}, {"diff", "w", "12z00"},
			{"balance", offA, "chain-sat", "flokicoin", "10", "4", "6", "no-pay-address"}, {"found", "flokicoin", dA, "pending"}},
		{{"expiration", "100"}, {"every", "60"}},
	}
	fuzzEvent(f, KindReport, seeds, func(t *testing.T, ev *nip01.Event) {
		_, _ = ParseReportRequest(ev, 0)
		for _, scope := range []Scope{ScopeOwner, ScopeGuest} {
			rp, err := ParseReport(ev, scope)
			if err != nil {
				continue
			}
			if scope == ScopeGuest && (rp.Work != "" || rp.D != "" || rp.Queue != 0 || rp.Count > MaxGuestWorkers) {
				t.Fatalf("a guest's report with owner tags: %+v", rp)
			}
			if scope == ScopeOwner && len(rp.Balances) > 0 {
				t.Fatal("an owner's report with balances")
			}
			if rp.State == "" || rp.Work == "" && scope == ScopeOwner || rp.Parts > 1 {
				continue // a skipped state or work is not written back
			}
			out, err := rp.Rumors(alice, 1, 0)
			if err != nil {
				t.Fatalf("rewrite: %v", err)
			}
			back, err := ParseReport(&out[0], scope)
			if err != nil || len(back.Workers) != len(rp.Workers) || len(back.Balances) != len(rp.Balances) ||
				len(back.Found) != len(rp.Found) || back.State != rp.State || back.Since != rp.Since || back.D != rp.D {
				t.Fatalf("round trip: %v", err)
			}
		}
	})
}

// FuzzParseFound: parsing a found event never panics, and a parsed one's checks never panic.
func FuzzParseFound(f *testing.F) {
	f.Add("flokicoin-regtest", strings.Repeat("ab", 32), strings.Repeat("00", 80), "")
	f.Add("dogecoin-regtest", strings.Repeat("ab", 32), strings.Repeat("00", 80), strings.Repeat("01", 200))
	f.Add("dogecoin-regtest", strings.Repeat("ab", 32), strings.Repeat("00", 80), strings.Repeat("fd", MaxAuxPoW+1)) // a huge proof
	reg := types.Default()
	f.Fuzz(func(t *testing.T, c, block, header, aux string) {
		fd := Found{Chain: types.ChainID(c), Block: block}
		fd.Header, _ = hex.DecodeString(header)
		if aux != "" {
			fd.AuxPoW, _ = hex.DecodeString(aux)
		}
		ev, err := fd.Sign(rigSecret)
		if err != nil {
			return
		}
		if got, err := VerifyFound(&ev, reg); err == nil && got.Block != block {
			t.Fatal("verified a different block")
		}
		if fd.AuxPoW != nil {
			if a, err := ParseAuxPoW(fd.AuxPoW); len(fd.AuxPoW) > MaxAuxPoW && !errors.Is(err, ErrAuxPoWTooLarge) {
				t.Fatal("a proof past the cap parsed")
			} else if err == nil {
				b, err := a.MarshalBinary()
				if err != nil || !bytes.Equal(b, fd.AuxPoW) {
					t.Fatalf("AuxPoW round trip: %v", err)
				}
			}
		}
	})
}
