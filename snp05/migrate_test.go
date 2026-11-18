package snp05

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// The snps vector file's offer predates the pricing tag, so no receipt of it is well-formed now (SNP-05: a receipt
// exists only for an offer priced pot or per_note). The tests read the file migrated: each offer gains
// ["pricing", "pot"] and is re-signed by the issuer, each relay note bound to it is re-mined to the new id, and each
// receipt is re-signed by its signer with the new offer id and the re-mined notes' keys (n tags, and min H in pay).
// Every outcome the file states is kept.

const malorySK = 0xBAD

func pubOf(n uint64) string {
	ev := nip01.Event{Kind: 1}
	_ = ev.Sign(sk(n))
	return ev.PubKey
}

type migration struct {
	ids map[string]string // old offer id → new
	hs  map[string]string // old note H → new
	who map[string]string // new note H → identity hex
}

func (m *migration) offer(t testing.TB, ev nip01.Event) nip01.Event {
	t.Helper()
	if slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "pricing" }) ||
		!slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "reward" }) {
		return ev
	}
	old := ev.ID
	ev.Tags = append([][]string{{"pricing", "pot"}}, ev.Tags...)
	if !slices.ContainsFunc(ev.Tags, func(tg []string) bool { return len(tg) > 0 && tg[0] == "method" }) {
		ev.Tags = append(ev.Tags, []string{"method", "lightning"})
	}
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	m.ids[old] = ev.ID
	return ev
}

func (m *migration) note(t testing.TB, raw string) string {
	t.Helper()
	b, _ := hex.DecodeString(raw)
	r, err := snp01.ParseRecord(b)
	if err != nil {
		return raw
	}
	var oldH [32]byte
	var n snp01.Note
	if snp01.Hash(&n, b) == nil {
		oldH = n.H
	}
	for old, fresh := range m.ids {
		if hex.EncodeToString(r.Binding) != old {
			continue
		}
		r.Binding, _ = hex.DecodeString(fresh)
		out, err := snp01.Mine(context.Background(), r, 0)
		if err != nil {
			t.Fatal(err)
		}
		nn, err := snp01.Verify(out)
		if err != nil {
			t.Fatal(err)
		}
		m.hs[hex.EncodeToString(oldH[:])] = hex.EncodeToString(nn.H[:])
		m.who[hex.EncodeToString(nn.H[:])] = hex.EncodeToString(nn.Identity[:])
		return hex.EncodeToString(out)
	}
	return raw
}

func (m *migration) receipt(t testing.TB, ev nip01.Event) nip01.Event {
	t.Helper()
	var key uint64
	switch ev.PubKey {
	case pubOf(issuerSK):
		key = issuerSK
	case pubOf(malorySK):
		key = malorySK
	default:
		return ev
	}
	badSig := func() bool { e := ev; return e.Verify() != nil }()
	tags := make([][]string, len(ev.Tags))
	for i, tg := range ev.Tags {
		tg = append([]string{}, tg...)
		switch {
		case len(tg) >= 2 && tg[0] == "e":
			if n, ok := m.ids[tg[1]]; ok {
				tg[1] = n
			}
		case len(tg) >= 2 && tg[0] == "n":
			if alg, h, ok := strings.Cut(tg[1], ":"); ok {
				if n, ok := m.hs[h]; ok {
					tg[1] = alg + ":" + n
				}
			}
		}
		tags[i] = tg
	}
	// A pay tag's min H is the smallest of the identity's listed notes: recomputed over the re-mined ones.
	listed := map[string]string{} // identity → smallest new H listed
	for _, tg := range tags {
		if len(tg) >= 2 && tg[0] == "n" {
			if _, h, ok := strings.Cut(tg[1], ":"); ok {
				if id, ok := m.who[h]; ok && (listed[id] == "" || h < listed[id]) {
					listed[id] = h
				}
			}
		}
	}
	for _, tg := range tags {
		if len(tg) >= 5 && tg[0] == "pay" {
			if n, ok := m.hs[tg[4]]; ok && listed[m.who[n]] != "" {
				tg[4] = listed[m.who[n]] // the owner of the old min H: the pay's identity, or another (a false receipt)
			}
		}
	}
	ev.Tags = tags
	if err := ev.Sign(sk(key)); err != nil {
		t.Fatal(err)
	}
	if badSig {
		ev.Sig = "00" + ev.Sig[2:]
	}
	return ev
}

func migrate(t testing.TB, v *vecFile) {
	t.Helper()
	m := &migration{ids: map[string]string{}, hs: map[string]string{}, who: map[string]string{}}
	v.Offer = m.offer(t, v.Offer)
	for i := range v.Malformed {
		if v.Malformed[i].Offer != nil {
			o := m.offer(t, *v.Malformed[i].Offer)
			v.Malformed[i].Offer = &o
		}
	}
	for i := range v.RelayNotes {
		v.RelayNotes[i] = m.note(t, v.RelayNotes[i])
	}
	for i := range v.Receipts {
		v.Receipts[i].Receipt = m.receipt(t, v.Receipts[i].Receipt)
		for j, k := range v.Receipts[i].Omitted {
			if alg, h, ok := strings.Cut(k, ":"); ok {
				if n, ok := m.hs[h]; ok {
					v.Receipts[i].Omitted[j] = alg + ":" + n
				}
			}
		}
	}
	for i := range v.Cutoffs {
		v.Cutoffs[i].Receipt = m.receipt(t, v.Cutoffs[i].Receipt)
	}
	for i := range v.Malformed {
		v.Malformed[i].Receipt = m.receipt(t, v.Malformed[i].Receipt)
	}
	for i := range v.Equivocation.Receipts {
		v.Equivocation.Receipts[i] = m.receipt(t, v.Equivocation.Receipts[i])
	}
	for i := range v.EquivocationPairs {
		for j := range v.EquivocationPairs[i].Receipts {
			v.EquivocationPairs[i].Receipts[j] = m.receipt(t, v.EquivocationPairs[i].Receipts[j])
		}
	}
}
