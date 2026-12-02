package snp04

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// The snps vector file's offers predate the pricing tag (SNP-04 §Test vectors: "its offers with a reward predate the
// pricing tag"). Under the current rules a reward needs ["pricing", "pot"], so the tests read the file migrated:
// each offer with a reward gains the pricing tag and is re-signed by the issuer, and each note bound to the old
// offer id that the vector meant to answer (or to fail a later check) is re-mined to the new id. Every outcome the
// file states — rules, validity, answers, failing checks, contributions, the split — is kept, except the two cases
// whose rule SNP-04 changed, rewritten in legacyRules.
var legacyRules = map[string]string{
	// Any method name is now valid: an offer whose methods the reader does not know pays it nothing.
	"method not lightning or onchain": "",
	// A method needs a pricing tag; the old rule tied it to the reward.
	"method without reward": string(RuleMethod),
}

func migrateOffer(t testing.TB, ev nip01.Event, ids map[string]string) nip01.Event {
	t.Helper()
	hasReward := slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "reward" })
	hasPricing := slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "pricing" })
	if !hasReward || hasPricing {
		return ev
	}
	old := ev.ID
	badSig := ev.PubKey != "" && func() bool { e := ev; return e.Verify() != nil }()
	ev.Tags = append([][]string{{"pricing", PricingPot}}, ev.Tags...)
	if !slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "method" }) {
		ev.Tags = append(ev.Tags, []string{"method", MethodLightning})
	}
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	if badSig {
		ev.Sig = "00" + ev.Sig[2:]
	}
	ids[old] = ev.ID
	return ev
}

// remine re-mines record raw to the new id when it is bound to an old offer id of ids; other records are returned
// as they are.
func remine(t testing.TB, raw string, ids map[string]string) string {
	t.Helper()
	b, _ := hex.DecodeString(raw)
	r, err := snp01.ParseRecord(b)
	if err != nil {
		return raw
	}
	for old, fresh := range ids {
		ob, _ := hex.DecodeString(old)
		if bytes.Equal(r.Binding, ob) {
			r.Binding, _ = hex.DecodeString(fresh)
			out, err := snp01.Mine(context.Background(), r, 0)
			if err != nil {
				t.Fatal(err)
			}
			return hex.EncodeToString(out)
		}
	}
	return raw
}

func migrate(t testing.TB, v *vecFile) {
	t.Helper()
	ids := map[string]string{}
	v.Offer = migrateOffer(t, v.Offer, ids)
	for i := range v.InvalidOffers {
		c := &v.InvalidOffers[i]
		c.Offer = migrateOffer(t, c.Offer, ids)
		if r, ok := legacyRules[c.Case]; ok {
			c.Rule = r
		}
	}
	for i := range v.OfferEdges {
		v.OfferEdges[i].Offer = migrateOffer(t, v.OfferEdges[i].Offer, ids)
	}
	v.OnTarget.Offer = migrateOffer(t, v.OnTarget.Offer, ids)
	v.ViaEvents.Offer = migrateOffer(t, v.ViaEvents.Offer, ids)
	only := map[string]string{} // the main offer's id only: other offers' notes are bound to targets and events
	for old, fresh := range ids {
		if fresh == v.Offer.ID {
			only[old] = fresh
		}
	}
	for i := range v.Notes {
		v.Notes[i].Record = remine(t, v.Notes[i].Record, only)
		n, err := snp01.Verify(mustHex(t, v.Notes[i].Record))
		if err != nil {
			t.Fatal(err)
		}
		v.Notes[i].H = hex.EncodeToString(n.H[:])
	}
	v.Duplicate.Record = v.Notes[0].Record
	for i := range v.NotAnswering {
		c := &v.NotAnswering[i]
		if c.FailsCheck == string(CheckZ) { // fails the z check, after the binding check: bound to the new id
			c.Record = remine(t, c.Record, only)
		}
	}
}

func mustHex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
