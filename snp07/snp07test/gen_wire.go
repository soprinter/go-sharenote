package snp07test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func sha256d(out *[32]byte, b []byte) { pow.Sha256d(out, b) }

func feeBig(v uint64, ppm uint32) *big.Int {
	x := new(big.Int).Mul(new(big.Int).SetUint64(v), big.NewInt(int64(ppm)))
	return x.Div(x, big.NewInt(1_000_000))
}

func wire(m proto.Message) string {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		panic(err)
	}
	return hx(b)
}

// withField appends an unknown length-delimited field to a message's encoding.
func withField(msg string, num protowire.Number, payload []byte) string {
	b := MustHex(msg)
	b = protowire.AppendTag(b, num, protowire.BytesType)
	b = protowire.AppendBytes(b, payload)
	return hx(b)
}

func genDecode(b *builder) {
	fx := New(Default)
	reg := fx.Registry
	terms := TermsToJSON(fx.Terms, nil, nil)
	ok := map[string]any{"error": nil, "check": nil}
	fail := func(e string, reopen bool) map[string]any {
		return map[string]any{"error": e, "reopen": reopen, "template": nil}
	}

	// A Full, an unchanged aux chain by AuxRef, an aux tip by AuxDelta, the aux chain removed, and back.
	var enc snp07.Encoder
	t1 := clone(fx.Template)
	m1 := enc.Full(t1)
	t2 := clone(t1)
	t2.ID, t2.Token, t2.Clean = []byte("tpl-0002"), []byte("token-0002"), false
	m2 := enc.Full(t2)
	t3 := clone(t2)
	t3.ID, t3.Token = []byte("tpl-0003"), []byte("token-0003")
	h := t3.Aux[0].Header
	t3.Aux[0].Height++
	t3.Aux[0].Coinbase = AuxCoinbase(uint32(t3.Aux[0].Height), Outputs(Default.AuxValue, 0, PayoutAux, FeeAux, false))
	t3.Aux[0].Header = snp02.NewHeader(h.Version(), [32]byte{0xaa, 0xbb}, merkleOf(t3.Aux[0].Coinbase), h.Time()+30, h.Bits(), 0)
	Rebranch(reg, t3)
	m3, err := enc.Delta(t3)
	if err != nil {
		panic(err)
	}
	t4 := clone(t3)
	t4.ID, t4.Token, t4.Aux = []byte("tpl-0004"), []byte("token-0004"), nil
	t4.Omitted = []snp07.Omitted{{Chain: Aux, Code: "degraded", Reason: "node-down", Since: 1_800_000_030}}
	Rebranch(reg, t4)
	m4, _ := enc.Delta(t4)
	t5 := clone(t3)
	t5.ID, t5.Token, t5.Clean = []byte("tpl-0005"), []byte("token-0005"), true
	t5.PrevBlock = [32]byte{0x55}
	m5 := enc.Full(t5)
	b.addSeq("decode", "Full, then AuxRef, AuxDelta (aux tip), AuxDelta (aux removed), Full referencing the last aux commit",
		DecodeInput{Messages: []string{wire(m1), wire(m2), wire(m3), wire(m4), wire(m5)}, Terms: &terms},
		[]map[string]any{
			{"error": nil, "check": nil, "template": TemplateToJSON(t1)},
			{"error": nil, "check": nil, "template": TemplateToJSON(t2)},
			{"error": nil, "check": nil, "template": TemplateToJSON(t3)},
			{"error": nil, "check": nil, "template": TemplateToJSON(t4)},
			{"error": nil, "template": TemplateToJSON(t5)},
		})

	first := func(name string, m proto.Message, w map[string]any) {
		b.addSeq("decode", name, DecodeInput{Messages: []string{wire(m)}}, []map[string]any{w})
	}
	full := func(f func(*snp07v1.Full), g func(*snp07v1.Template)) *snp07v1.Template {
		var e snp07.Encoder
		m := e.Full(clone(fx.Template))
		f(m.GetFull())
		if g != nil {
			g(m)
		}
		return m
	}
	nop := func(*snp07v1.Full) {}
	// "In full" means the v1 fields (P3F5-9, P3R5-EXT-01): an unknown field in a delivered AuxCommit is dropped, so the
	// template — its CheckedTemplate digest and the submission built from it — is the one without it.
	// The decode outputs carry the template digest and a fixed share's submission bytes (P3R6-EXT-01, P3F6-7):
	// protojson cannot show an unknown field, these do; each case has a twin without the field, with equal outputs.
	rec := Record()
	share := &ShareJSON{Record: RecordJSON{Algorithm: rec.Algorithm, Identity: hx(rec.Identity[:]), ZBit: rec.ZBit.String(), Binding: hx(rec.Binding)},
		Extranonce: "0001020304050607", Nonce: 7, Group: Group}
	field99 := func(c *snp07v1.AuxCommit) {
		c.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	}
	pinned := func(t *snp07.Template) map[string]any {
		d, err := snp07.TemplateDigestOf(t)
		if err != nil {
			panic(err)
		}
		sb := shareSubmission(t, share)
		if sb == nil {
			panic("snp07test: no submission of the fixed share")
		}
		return map[string]any{"error": nil, "template": TemplateToJSON(t), "template_digest": hx(d[:]), "submission": sb}
	}
	firstShare := func(name string, m proto.Message, w map[string]any) {
		b.addSeq("decode", name, DecodeInput{Messages: []string{wire(m)}, Share: share}, []map[string]any{w})
	}
	firstShare("an AuxCommit carrying an unknown field (99): decodes, the field dropped; the template, its digest and its submission are those without it",
		full(func(f *snp07v1.Full) { field99(f.Aux[0].GetCommit()) }, nil), pinned(fx.Template))
	firstShare("the same Full without the unknown field (the twin): the same template, digest and submission",
		full(nop, nil), pinned(fx.Template))
	upsert99 := proto.Clone(m3).(*snp07v1.Template)
	field99(upsert99.GetAuxDelta().GetUpsert()[0])
	for _, c := range []struct {
		name string
		m    *snp07v1.Template
	}{
		{"an AuxDelta upsert carrying an unknown field (99): the field dropped; the template, its digest and its submission are those without it", upsert99},
		{"the same AuxDelta without the unknown field (the twin): the same template, digest and submission", m3},
	} {
		b.addSeq("decode", c.name, DecodeInput{Messages: []string{wire(m1), wire(m2), wire(c.m)}, Share: share},
			[]map[string]any{{"error": nil}, {"error": nil}, pinned(t3)})
	}
	first("first message an AuxDelta", m3, fail("first-not-full", true))
	first("first Full with an AuxRef", full(func(f *snp07v1.Full) {
		f.Aux[0] = &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Ref{Ref: &snp07v1.AuxRef{Chain: string(Aux)}}}
	}, nil), fail("first-not-full", true))
	first("id of 129 bytes", full(nop, func(m *snp07v1.Template) { m.Id = make([]byte, 129) }), fail("id", false))
	first("id of 128 bytes: decodes", full(nop, func(m *snp07v1.Template) { m.Id = bytes.Repeat([]byte{1}, 128) }), map[string]any{"error": nil})
	first("token empty", full(nop, func(m *snp07v1.Template) { m.Token = nil }), fail("token", false))
	first("token of 65 bytes", full(nop, func(m *snp07v1.Template) { m.Token = make([]byte, 65) }), fail("token", false))
	first("token of 64 bytes: decodes", full(nop, func(m *snp07v1.Template) { m.Token = make([]byte, 64) }), map[string]any{"error": nil})
	first("extranonce_size 3", full(func(f *snp07v1.Full) { f.ExtranonceSize = 3 }, nil), fail("extranonce-size", false))
	first("extranonce_size 17", full(func(f *snp07v1.Full) { f.ExtranonceSize = 17 }, nil), fail("extranonce-size", false))
	first("prev_block of 31 bytes", full(func(f *snp07v1.Full) { f.PrevBlock = f.PrevBlock[:31] }, nil), fail("prev-block", false))
	first("coinbase_branch of 31 hashes", full(func(f *snp07v1.Full) {
		for len(f.CoinbaseBranch) < 31 {
			f.CoinbaseBranch = append(f.CoinbaseBranch, make([]byte, 32))
		}
	}, nil), fail("branch-length", false))
	first("an aux header of 79 bytes", full(func(f *snp07v1.Full) {
		f.Aux[0].GetCommit().Header = f.Aux[0].GetCommit().Header[:79]
	}, nil), fail("aux-header", false))
	first("one aux chain twice", full(func(f *snp07v1.Full) { f.Aux = append(f.Aux, f.Aux[0]) }, nil), fail("aux-duplicate", false))
	first("an aux chain name that is not a ChainId", full(func(f *snp07v1.Full) {
		f.Aux[0].GetCommit().Chain = "Dogecoin_Regtest"
	}, nil), fail("chain-name", false))
	first("a parent chain name that is not a ChainId", full(func(f *snp07v1.Full) { f.Chain = "" }, nil), fail("chain-name", false))
	first("no aux tree", full(func(f *snp07v1.Full) { f.Tree = nil }, nil), fail("no-tree", false))

	// Negotiation: unknown oneof cases reopen; an unknown field is ignored.
	plain := wire(&snp07v1.Template{Id: []byte("tpl-x"), Token: []byte("t")})
	b.addSeq("decode", "unknown Template.body case (field 6): discard and reopen",
		DecodeInput{Messages: []string{withField(plain, 6, []byte{0x0a, 0x01, 0x41})}}, []map[string]any{fail("unknown-case", true)})
	mf := full(nop, nil)
	ae := wire(&snp07v1.AuxEntry{})
	_ = ae
	unknownEntry := full(func(f *snp07v1.Full) { f.Aux[0] = &snp07v1.AuxEntry{} }, nil)
	ue := MustHex(wire(unknownEntry))
	_ = ue
	// An AuxEntry whose only field is number 3 (a case after v1).
	fe := proto.Clone(mf.GetFull()).(*snp07v1.Full)
	fe.Aux = nil
	base := MustHex(wire(&snp07v1.Template{Id: mf.Id, Token: mf.Token, Body: &snp07v1.Template_Full{Full: fe}}))
	entry := protowire.AppendTag(nil, 3, protowire.BytesType)
	entry = protowire.AppendBytes(entry, []byte{0x0a, 0x01, 0x41})
	fullBytes := protowire.AppendTag(nil, 17, protowire.BytesType)
	fullBytes = protowire.AppendBytes(fullBytes, entry)
	b.addSeq("decode", "unknown AuxEntry case (field 3): discard and reopen",
		DecodeInput{Messages: []string{hx(appendToFull(base, fullBytes))}}, []map[string]any{fail("unknown-case", true)})
	b.addSeq("decode", "an unknown field in Full (field 99): ignored, the template checks",
		DecodeInput{Messages: []string{hx(appendToFull(MustHex(wire(mf)), unknownField(99)))}, Terms: &terms},
		[]map[string]any{ok})
	b.addSeq("decode", "AuxDelta against a base the stream did not write last: reopen",
		DecodeInput{Messages: []string{wire(m1), wire(m2), wire(deltaWithBase(m3, []byte("tpl-0001")))}},
		[]map[string]any{{"error": nil}, {"error": nil}, fail("unknown-base", true)})
	ref := full(func(f *snp07v1.Full) {
		f.Aux = append(f.Aux, &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Ref{Ref: &snp07v1.AuxRef{Chain: string(types.PepecoinRegtest)}}})
	}, func(m *snp07v1.Template) { m.Id = []byte("tpl-ref") })
	b.addSeq("decode", "AuxRef to a chain never written on the stream: reopen",
		DecodeInput{Messages: []string{wire(m1), wire(ref)}}, []map[string]any{{"error": nil}, fail("unknown-ref", true)})
	rm := proto.Clone(m4).(*snp07v1.Template)
	rm.GetAuxDelta().BaseId = []byte("tpl-0001")
	rm.GetAuxDelta().Removed = []string{string(Aux), string(Aux)}
	absent := proto.Clone(m4).(*snp07v1.Template)
	absent.GetAuxDelta().BaseId = []byte("tpl-0001")
	absent.GetAuxDelta().Removed = []string{string(types.PepecoinRegtest)}
	b.addSeq("decode", "AuxDelta removing a chain its base lacks: discard and reopen",
		DecodeInput{Messages: []string{wire(m1), wire(absent)}}, []map[string]any{{"error": nil}, fail("delta-chain", true)})
	both := proto.Clone(m3).(*snp07v1.Template)
	both.GetAuxDelta().BaseId = []byte("tpl-0001")
	both.GetAuxDelta().Removed = []string{string(Aux)}
	b.addSeq("decode", "AuxDelta upserting and removing the same chain: discard and reopen",
		DecodeInput{Messages: []string{wire(m1), wire(both)}}, []map[string]any{{"error": nil}, fail("delta-chain", true)})
	b.addSeq("decode", "AuxDelta removing a chain twice",
		DecodeInput{Messages: []string{wire(m1), wire(rm)}}, []map[string]any{{"error": nil}, fail("delta-chain", true)})

	// Bounds (P3R1-LAT-01): counted before any entry is decoded.
	refs := func(n int) []*snp07v1.AuxEntry {
		out := make([]*snp07v1.AuxEntry, n)
		for i := range out {
			out[i] = &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Ref{Ref: &snp07v1.AuxRef{Chain: fmt.Sprintf("c%d", i)}}}
		}
		return out
	}
	first("a Full of 256 aux entries: too many, dropped before decoding them", full(func(f *snp07v1.Full) { f.Aux = refs(256) }, nil), fail("too-many", false))
	first("a Full of 33 features: too many", full(func(f *snp07v1.Full) {
		for i := range 33 {
			f.Features = append(f.Features, fmt.Sprintf("snp07.f%d", i))
		}
	}, nil), fail("too-many", false))
	first("a Full of 256 omitted chains: too many", full(func(f *snp07v1.Full) {
		for i := range 256 {
			f.Omitted = append(f.Omitted, &snp07v1.Omitted{Chain: fmt.Sprintf("c%d", i), Code: "degraded", Reason: "node-down"})
		}
	}, nil), fail("too-many", false))
	// Template.features (P3 R2 EXT-02): only on the stream's first Full, a subset of the request; else the views
	// differ — discard the template and reopen.
	feats := func(l ...string) func(*snp07v1.Full) { return func(f *snp07v1.Full) { f.Features = l } }
	req := []string{"snp07.client-tree", "snp07.x"}
	seq := func(name string, requested []string, ms []*snp07v1.Template, w []map[string]any) {
		var wire1 []string
		for _, m := range ms {
			wire1 = append(wire1, wire(m))
		}
		b.addSeq("decode", name, DecodeInput{Messages: wire1, Requested: requested}, w)
	}
	fok := func(fs ...string) map[string]any {
		return map[string]any{"error": nil, "reopen": false, "template": map[string]any{"features": append([]string{}, fs...)}}
	}
	seq("first Full naming a requested feature: in effect", req, []*snp07v1.Template{full(feats("snp07.x"), nil)}, []map[string]any{fok("snp07.x")})
	seq("first Full naming no feature: the v1 checks", req, []*snp07v1.Template{full(nop, nil)}, []map[string]any{fok()})
	seq("first Full naming a feature the request lacks: discard and reopen", req,
		[]*snp07v1.Template{full(feats("snp07.y"), nil)}, []map[string]any{fail("features", true)})
	seq("a v1 client (no request features) given a feature: discard and reopen", nil,
		[]*snp07v1.Template{full(feats("snp07.client-tree"), nil)}, []map[string]any{fail("features", true)})
	seq("first Full naming a feature outside the grammar: discard and reopen", []string{"snp07.x"},
		[]*snp07v1.Template{full(feats("snp07.X"), nil)}, []map[string]any{fail("features", true)})
	seq("first Full naming a feature twice: discard and reopen", req,
		[]*snp07v1.Template{full(feats("snp07.x", "snp07.x"), nil)}, []map[string]any{fail("features", true)})
	second := full(feats("snp07.x"), func(m *snp07v1.Template) { m.Id, m.Token = []byte("tpl-0002"), []byte("token-0002") })
	seq("features on a second Full: discard and reopen", req,
		[]*snp07v1.Template{full(feats("snp07.x"), nil), second}, []map[string]any{fok("snp07.x"), fail("features", true)})
	big := proto.Clone(m3).(*snp07v1.Template)
	big.GetAuxDelta().BaseId = []byte("tpl-0001")
	for i := range 255 {
		big.GetAuxDelta().Removed = append(big.GetAuxDelta().Removed, fmt.Sprintf("c%d", i))
	}
	b.addSeq("decode", "an AuxDelta of 1 upsert + 255 removed: too many, dropped before decoding them",
		DecodeInput{Messages: []string{wire(m1), wire(big)}}, []map[string]any{{"error": nil}, fail("too-many", false)})
	// A stream that writes AuxCommits for more than 255 chains overall: a delivery error.
	var se snp07.Encoder
	var msgs []string
	var want []map[string]any
	for i := range 3 {
		ft := clone(fx.Template)
		ft.Aux = nil
		for j := range 100 {
			a := fx.Template.Aux[0]
			a.Chain = types.ChainID(fmt.Sprintf("x%d-%d", i, j))
			ft.Aux = append(ft.Aux, a)
		}
		ft.ID = []byte(fmt.Sprintf("tpl-s%d", i))
		msgs = append(msgs, wire(se.Full(ft)))
		want = append(want, map[string]any{"error": nil})
	}
	want[2] = fail("stream-chains", true)
	b.addSeq("decode", "a stream writing AuxCommits for 300 chains: past 255, discard and reopen", DecodeInput{Messages: msgs}, want)
}

func unknownField(num protowire.Number) []byte {
	b := protowire.AppendTag(nil, num, protowire.VarintType)
	return protowire.AppendVarint(b, 1)
}

// appendToFull appends raw bytes inside the Full (field 3) of a Template encoding.
func appendToFull(tpl []byte, extra []byte) []byte {
	var out []byte
	for len(tpl) > 0 {
		n, t, l := protowire.ConsumeTag(tpl)
		tpl = tpl[l:]
		if n == 3 && t == protowire.BytesType {
			v, m := protowire.ConsumeBytes(tpl)
			tpl = tpl[m:]
			out = protowire.AppendTag(out, 3, protowire.BytesType)
			out = protowire.AppendBytes(out, append(append([]byte{}, v...), extra...))
			continue
		}
		m := protowire.ConsumeFieldValue(n, t, tpl)
		out = protowire.AppendTag(out, n, t)
		out = append(out, tpl[:m]...)
		tpl = tpl[m:]
	}
	return out
}

func deltaWithBase(m *snp07v1.Template, base []byte) *snp07v1.Template {
	c := proto.Clone(m).(*snp07v1.Template)
	c.GetAuxDelta().BaseId = base
	return c
}

// mineHeader finds a nonce so that the header clears bits (want true) or does not (want false).
func mineHeader(version int32, prev, root [32]byte, time, bits uint32, want bool) snp02.Header {
	for n := uint32(0); ; n++ {
		h := snp02.NewHeader(version, prev, root, time, bits, n)
		pw, _ := snp02.ParentHash(Algorithm, &h)
		if snp02.IsBlock(pw, bits) == want {
			return h
		}
	}
}

func genTips(b *builder) {
	var p0 [32]byte
	p0[0] = 0x10
	h1 := mineHeader(0x20000000, p0, [32]byte{1}, 1_800_000_000, Bits, true)
	var a [32]byte
	pow.Sha256d(&a, h1[:])
	h2 := mineHeader(0x20000000, a, [32]byte{2}, 1_800_000_060, Bits, true)
	var bb [32]byte
	pow.Sha256d(&bb, h2[:])
	ev := func(kind int32, h snp02.Header, block, prev [32]byte, at int64) EventJSON {
		return EventJSON{Chain: string(Parent), Kind: kind, Height: 1, Block: hx(block[:]), Prev: hx(prev[:]), Header: hx(h[:]), At: at}
	}
	type ask = struct {
		Chain string `json:"chain"`
		Prev  string `json:"prev_block"`
	}
	asks := []ask{{string(Parent), hx(bb[:])}, {string(Parent), hx(a[:])}, {string(Parent), hx([]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9})}}
	b.add("tips", "two tips connected: the viewed tip mined, the older known block not, an unknown block mined",
		TipsInput{Parent: string(Parent), Events: []EventJSON{ev(1, h1, a, p0, 100), ev(1, h2, bb, a, 160)}, Ask: asks, At: 165},
		map[string]any{"mineable": []any{true, false, true}, "reopen": false})
	// SPEC1-18: a stream opens (or resyncs) with each chain's last 6 blocks, oldest first: the last is the viewed tip
	{
		var backfill []EventJSON
		prev := p0
		var hashes [][32]byte
		for i := range 6 {
			h := mineHeader(0x20000000, prev, [32]byte{byte(0x40 + i)}, uint32(1_800_000_000+60*i), Bits, true)
			var blk [32]byte
			pow.Sha256d(&blk, h[:])
			backfill = append(backfill, ev(1, h, blk, prev, 100))
			hashes = append(hashes, blk)
			prev = blk
		}
		b.add("tips", "an open backfill of the last 6 blocks, oldest first: the last is the viewed tip, the others known and older",
			TipsInput{Parent: string(Parent), Events: backfill, At: 101, Ask: []struct {
				Chain string `json:"chain"`
				Prev  string `json:"prev_block"`
			}{{string(Parent), hx(hashes[5][:])}, {string(Parent), hx(hashes[4][:])}, {string(Parent), hx(hashes[0][:])}}},
			map[string]any{"mineable": []any{true, false, false}, "reopen": false})
	}
	b.add("tips", "the tip disconnected: its parent is the viewed tip again, the disconnected block is not mined",
		TipsInput{Parent: string(Parent), Events: []EventJSON{ev(1, h1, a, p0, 100), ev(1, h2, bb, a, 160), ev(2, h2, bb, a, 170)}, Ask: asks, At: 171},
		map[string]any{"mineable": []any{false, true, true}, "reopen": false})
	bad := h2
	bad[0] ^= 1
	b.add("tips", "a tip whose header does not hash to its block stays unconfirmed: reopen after 10 s",
		TipsInput{Parent: string(Parent), Events: []EventJSON{ev(1, bad, bb, a, 100)}, Ask: asks[:1], At: 110},
		map[string]any{"mineable": []any{true}, "reopen": true})
	b.add("tips", "unconfirmed for 9 s: no reopen yet",
		TipsInput{Parent: string(Parent), Events: []EventJSON{ev(1, bad, bb, a, 100)}, Ask: asks[:1], At: 109},
		map[string]any{"reopen": false})
	fab := func(i byte, at int64) EventJSON {
		var blk [32]byte
		blk[0], blk[1] = 0xfa, i
		return ev(1, bad, blk, a, at)
	}
	b.add("tips", "fabricated tips every 4 s: the view unconfirmed since the first, reopen 10 s after it (P3R2-LAT-06)",
		TipsInput{Parent: string(Parent), Events: []EventJSON{fab(1, 100), fab(2, 104), fab(3, 108)}, Ask: asks[:1], At: 110},
		map[string]any{"reopen": true})
	b.add("tips", "fabricated tips every 4 s, asked 9 s after the first: no reopen yet",
		TipsInput{Parent: string(Parent), Events: []EventJSON{fab(1, 100), fab(2, 104), fab(3, 108)}, Ask: asks[:1], At: 109},
		map[string]any{"reopen": false})
	weak := mineHeader(0x20000000, a, [32]byte{3}, 1_800_000_060, Bits, false)
	var wb [32]byte
	pow.Sha256d(&wb, weak[:])
	b.add("tips", "a parent tip whose header misses its own bits stays unconfirmed",
		TipsInput{Parent: string(Parent), Events: []EventJSON{ev(1, weak, wb, a, 100)}, Ask: asks[:1], At: 111},
		map[string]any{"reopen": true})
	unk := ev(3, h1, a, p0, 100)
	b.add("tips", "an unknown event kind is ignored", TipsInput{Parent: string(Parent), Events: []EventJSON{unk}, Ask: asks[1:2], At: 200},
		map[string]any{"mineable": []any{true}, "reopen": false})
	other := ev(1, h1, a, p0, 100)
	other.Chain = "unknown-chain"
	b.add("tips", "a chain the registry lacks is ignored", TipsInput{Parent: string(Parent), Events: []EventJSON{other}, Ask: asks[1:2], At: 200},
		map[string]any{"mineable": []any{true}, "reopen": false})
}

func genNegotiation(b *builder) {
	add := func(name string, in NegotiationInput, r any) {
		b.add("negotiation", name, in, map[string]any{"reaction": r})
	}
	add("Omitted known code and reason", NegotiationInput{Row: "omitted", Code: "degraded", Reason: "no-peers"}, snp07.ReactAccepted)
	add("Omitted unknown code: mine on without that chain", NegotiationInput{Row: "omitted", Code: "paused", Reason: "no-peers"}, snp07.ReactMineOn)
	add("Omitted unknown reason: mine on without that chain", NegotiationInput{Row: "omitted", Code: "degraded", Reason: "solar-flare"}, snp07.ReactMineOn)
	add("State 2: accepted", NegotiationInput{Row: "state", Value: 2}, "accepted")
	add("State 6: orphaned", NegotiationInput{Row: "state", Value: 6}, "orphaned")
	add("State 7 (post-v1): shown as unknown", NegotiationInput{Row: "state", Value: 7}, "unknown")
	add("ChainEvent kind 3 (post-v1): ignored", NegotiationInput{Row: "event-kind", Value: 3}, snp07.ReactIgnore)
	add("ChainEvent kind 1", NegotiationInput{Row: "event-kind", Value: 1}, snp07.ReactAccepted)
	add("refusal code outside v1: fault", NegotiationInput{Row: "refusal", Code: "quota-moved"}, snp07.ReactFault)
	add("refusal code refused-ineligible (the v1 fallback)", NegotiationInput{Row: "refusal", Code: "refused-ineligible"}, snp07.ReactAccepted)
	add("a ChainView chain the registry lacks: ignored", NegotiationInput{Row: "chain", Chain: "newcoin"}, snp07.ReactIgnore)
	add("a ChainView chain the registry holds", NegotiationInput{Row: "chain", Chain: string(Aux)}, snp07.ReactAccepted)
	// The money-bearing unknowns of Account (P3R1-EXT-08).
	add("AccountInfo.entitlement unset: needs a newer client, no order", NegotiationInput{Row: "entitlement", Value: 0}, snp07.ReactNeedsNewer)
	add("AccountInfo.entitlement case 9 (post-v1): needs a newer client, no order", NegotiationInput{Row: "entitlement", Value: 9}, snp07.ReactNeedsNewer)
	add("AccountInfo.entitlement prepaid", NegotiationInput{Row: "entitlement", Value: 4}, snp07.ReactAccepted)
	add("AccountInfo.entitlement fee_only", NegotiationInput{Row: "entitlement", Value: 5}, snp07.ReactAccepted)
	add("CreditEntry.source case 8 (post-v1): shown unknown, never paid time", NegotiationInput{Row: "credit-source", Value: 8}, snp07.ReactNotPaid)
	add("CreditEntry.source unset: shown unknown, never paid time", NegotiationInput{Row: "credit-source", Value: 0}, snp07.ReactNotPaid)
	add("CreditEntry.source zap", NegotiationInput{Row: "credit-source", Value: 2}, snp07.ReactAccepted)
	add("HeldReason 6 (post-v1): shown unknown, never paid time", NegotiationInput{Row: "held-reason", Value: 6}, snp07.ReactNotPaid)
	add("HeldReason 5 (overpaid: the excess above the zap's amount)", NegotiationInput{Row: "held-reason", Value: 5}, snp07.ReactAccepted)
	add("HeldReason 4 (unmappable, never sent): shown unknown", NegotiationInput{Row: "held-reason", Value: 4}, snp07.ReactNotPaid)
	add("HeldReason 2 (over-cap)", NegotiationInput{Row: "held-reason", Value: 2}, snp07.ReactAccepted)
	add("ManualCredit.reason unknown: display only", NegotiationInput{Row: "manual-reason", Reason: "goodwill"}, snp07.ReactDisplay)
	add("ManualCredit.reason outage", NegotiationInput{Row: "manual-reason", Reason: "outage"}, snp07.ReactAccepted)
	add("AdjustmentCredit.reason unknown: display only", NegotiationInput{Row: "adjustment-reason", Reason: "refund"}, snp07.ReactDisplay)
	add("a ChainEvent chain the registry lacks: ignored", NegotiationInput{Row: "chain", Chain: "newcoin-regtest"}, snp07.ReactIgnore)
	add("a block reason outside the reason list: shown as unknown", NegotiationInput{Row: "block-reason", Reason: "bad-txns-inputs-missingorspent"}, snp07.ReactUnknown)
	add("block reason not-delivered", NegotiationInput{Row: "block-reason", Reason: "not-delivered"}, snp07.ReactAccepted)
	add("block reason node-rejected", NegotiationInput{Row: "block-reason", Reason: "node-rejected"}, snp07.ReactAccepted)
	// Feature names (P3R1-EXT-07): the grammar, ASCII space/tab trimmed only, at most 32.
	feat := func(name, header string, want []string) {
		b.add("negotiation", name, NegotiationInput{Row: "features", Code: header}, map[string]any{"reaction": want})
	}
	feat("features: names trimmed of spaces and tabs, a repeat once", " snp07.client-tree,\tsnp03.a-1 , snp07.client-tree", []string{"snp07.client-tree", "snp03.a-1"})
	feat("features: U+FEFF and NBSP are not trimmed", "\ufeffsnp07.x,snp07.y\u00a0,snp07.z", []string{"snp07.z"})
	feat("features: upper case, a short snp number, a leading digit or dash: skipped", "SNP07.x,snp07.X,snp7.x,snp07.1x,snp07.-x,snp07.ok", []string{"snp07.ok"})
	feat("features: 32 letters after the dot kept, 33 skipped", "snp07."+strings.Repeat("a", 32)+",snp07."+strings.Repeat("b", 33),
		[]string{"snp07." + strings.Repeat("a", 32)})
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("snp07.f%d", i))
	}
	feat("features: 40 names, the first 32 kept", strings.Join(many, ","), many[:32])
	feat("features: empty header, the v1 set", "", []string{})
	// The header reads the first 32 comma-separated elements, a skipped or repeated one counted (P3R3-EXT-02, P3F3-9).
	feat("features: 32 malformed elements, then a name: the name is past the first 32, not granted",
		strings.Repeat("x,", 32)+"snp07.a", []string{})
	feat("features: 31 repeats of a name, then another: both read (32 elements)",
		strings.Repeat("snp07.a,", 31)+"snp07.b", []string{"snp07.a", "snp07.b"})
	feat("features: 31 empty elements, then a name: read, the 33rd not",
		strings.Repeat(",", 31)+"snp07.a,snp07.b", []string{"snp07.a"})
	// The signed list (P3 R2 EXT-02): each element one name, never split or trimmed; the first 32 elements read.
	list := func(name string, l []string, want []string) {
		b.add("negotiation", name, NegotiationInput{Row: "feature-list", List: l}, map[string]any{"reaction": want})
	}
	list("feature list: an element holding a comma is skipped, never split", []string{"snp07.a,snp07.b", "snp07.c"}, []string{"snp07.c"})
	list("feature list: a padded element is skipped, never trimmed", []string{" snp07.a", "snp07.b	", "snp07.c"}, []string{"snp07.c"})
	list("feature list: a repeat counts once", []string{"snp07.a", "snp07.a", "snp07.b"}, []string{"snp07.a", "snp07.b"})
	list("feature list: an element outside the grammar is skipped", []string{"SNP07.a", "snp07.", "", "snp07.ok"}, []string{"snp07.ok"})
	withBad := append([]string{"bad name"}, many[:32]...)
	list("feature list: only the first 32 elements are read (a skipped one counts)", withBad, many[:31])
	list("feature list: empty, the v1 set", []string{}, []string{})
}

// Client is the fixture's client key, which signs calls and zap requests.
var Client = Key("snp07test client")

const endpoint = "https://nsp1.example.com"

func signedAuth(method string, body []byte, at time.Time, f func(*nip01.Event)) json.RawMessage {
	ev := snp07.AuthEvent(endpoint, method, body, at)
	if f != nil {
		f(ev)
	}
	if err := ev.Sign(Hex(Client)); err != nil {
		panic(err)
	}
	raw, _ := json.Marshal(ev)
	return raw
}

func genAuth(b *builder) {
	req := &snp07v1.WorkRequest{Group: Group, Announcement: Version1, Payouts: []*snp07v1.ChainPayout{
		{Chain: string(Parent), Script: PayoutParent}, {Chain: string(Aux), Script: PayoutAux}}}
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	now := time.Unix(1_800_000_000, 0)
	m := snp07v1.Templates_WorkStream_FullMethodName
	key := hx(func() []byte { k := XOnly(Client); return k[:] }())
	add := func(name string, in AuthInput, w map[string]any) { b.add("auth", name, in, w) }
	in := func(ev json.RawMessage, reqBytes []byte) AuthInput {
		return AuthInput{Endpoint: endpoint, Method: m, Request: hx(reqBytes), Event: ev, Now: now.Unix(), Started: now.Unix() - 3600}
	}
	good := signedAuth(m, body, now, nil)
	add("NIP-98 over the exact request bytes", in(good, body), map[string]any{"key": key, "code": nil})
	add("the same bytes with an unknown field appended (a re-encoding): payload-mismatch",
		in(good, append(append([]byte{}, body...), unknownField(99)...)), map[string]any{"code": "auth-invalid", "why": "payload-mismatch"})
	other := in(good, body)
	other.Endpoint = "https://nsp2.example.com"
	add("signed for another endpoint: url", other, map[string]any{"code": "auth-invalid", "why": "url"})
	sub := in(good, body)
	sub.Method = snp07v1.Templates_SubmitBlock_FullMethodName
	add("signed for another method of the service: url", sub, map[string]any{"code": "auth-invalid", "why": "url"})
	get := signedAuth(m, body, now, func(e *nip01.Event) {
		for _, t := range e.Tags {
			if t[0] == "method" {
				t[1] = "GET"
			}
		}
	})
	add("method GET: method", in(get, body), map[string]any{"code": "auth-invalid", "why": "method"})
	add("created_at 61 s behind: clock-skew", in(signedAuth(m, body, now.Add(-61*time.Second), nil), body), map[string]any{"code": "auth-invalid", "why": "clock-skew"})
	add("created_at 60 s ahead: accepted", in(signedAuth(m, body, now.Add(60*time.Second), nil), body), map[string]any{"key": key})
	early := in(signedAuth(m, body, now.Add(-30*time.Second), nil), body)
	early.Started = now.Unix() - 10
	add("created_at before the NSP's last start: auth-replayed", early, map[string]any{"code": "auth-replayed"})
	var ev nip01.Event
	_ = json.Unmarshal(good, &ev)
	seen := in(good, body)
	seen.Seen = []string{ev.ID}
	add("an event id already accepted: auth-replayed", seen, map[string]any{"code": "auth-replayed"})
	ev.Sig = ev.Sig[:len(ev.Sig)-2] + "00"
	forged, _ := json.Marshal(&ev)
	add("a forged signature: bad-sig", in(forged, body), map[string]any{"code": "auth-invalid", "why": "bad-sig"})

	// A readable event that is no NIP-98 event of a call (P3F6-6, P3R6-UX-01): shape, never bad-sig — the signature
	// is fine, the client built the wrong event.
	shape := map[string]any{"code": "auth-invalid", "why": "shape", "key": nil}
	tagged := func(f func([][]string) [][]string) json.RawMessage {
		return signedAuth(m, body, now, func(e *nip01.Event) { e.Tags = f(e.Tags) })
	}
	drop := func(name string) func([][]string) [][]string {
		return func(ts [][]string) [][]string {
			return slices.DeleteFunc(ts, func(t []string) bool { return t[0] == name })
		}
	}
	twice := func(name string) func([][]string) [][]string {
		return func(ts [][]string) [][]string {
			for _, t := range ts {
				if t[0] == name {
					return append(ts, slices.Clone(t))
				}
			}
			panic("snp07test: no " + name + " tag")
		}
	}
	add("kind 1, signed: shape", in(signedAuth(m, body, now, func(e *nip01.Event) { e.Kind = 1 }), body), shape)
	add("kind 27234, signed: shape", in(signedAuth(m, body, now, func(e *nip01.Event) { e.Kind = 27234 }), body), shape)
	add("no u tag, signed: shape", in(tagged(drop("u")), body), shape)
	add("no method tag, signed: shape", in(tagged(drop("method")), body), shape)
	add("the u tag twice (the same value), signed: shape", in(tagged(twice("u")), body), shape)
	add("the method tag twice (the same value), signed: shape", in(tagged(twice("method")), body), shape)
	add("a u tag without a value, signed: shape", in(tagged(func(ts [][]string) [][]string {
		for i, t := range ts {
			if t[0] == "u" {
				ts[i] = t[:1]
			}
		}
		return ts
	}), body), shape)

	// The one NIP-98 tag rule (P3R7-COR-05, ATT-04): each u, method and payload tag of exactly two elements, at most one
	// payload, compared byte for byte with the lowercase hex hash — the rule of SNP-09's caller proof.
	extend := func(name string) func([][]string) [][]string {
		return func(ts [][]string) [][]string {
			for i, t := range ts {
				if t[0] == name {
					ts[i] = append(slices.Clone(t), "x")
				}
			}
			return ts
		}
	}
	add("a u tag of three elements, signed: shape", in(tagged(extend("u")), body), shape)
	add("a method tag of three elements, signed: shape", in(tagged(extend("method")), body), shape)
	add("a payload tag of three elements, signed: shape", in(tagged(extend("payload")), body), shape)
	add("the payload tag twice (the same value), signed: shape", in(tagged(twice("payload")), body), shape)
	add("a payload tag without a value, signed: shape", in(tagged(func(ts [][]string) [][]string {
		for i, t := range ts {
			if t[0] == "payload" {
				ts[i] = t[:1]
			}
		}
		return ts
	}), body), shape)
	add("the payload in upper-case hex, signed: payload-mismatch (byte for byte)", in(tagged(func(ts [][]string) [][]string {
		for _, t := range ts {
			if t[0] == "payload" {
				t[1] = strings.ToUpper(t[1])
			}
		}
		return ts
	}), body), map[string]any{"code": "auth-invalid", "why": "payload-mismatch", "key": nil})
	add("no payload tag, signed: payload-mismatch", in(tagged(drop("payload")), body), map[string]any{"code": "auth-invalid", "why": "payload-mismatch", "key": nil})
	// P3R8-UX-L01: the payload tag is always required, a 0-byte request message (ChainInfo for all chains) included.
	emptyHash := sha256.Sum256(nil)
	withPayload := func(p string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			e.Tags = slices.DeleteFunc(e.Tags, func(t []string) bool { return t[0] == "payload" })
			if p != "" {
				e.Tags = append(e.Tags, []string{"payload", p})
			}
		}
	}
	add("a 0-byte request message, payload the SHA-256 of the empty string: accepted",
		in(signedAuth(m, []byte{}, now, withPayload(hex.EncodeToString(emptyHash[:]))), []byte{}), map[string]any{"key": key, "code": nil})
	add("a 0-byte request message, no payload tag: payload-mismatch",
		in(signedAuth(m, []byte{}, now, withPayload("")), []byte{}), map[string]any{"code": "auth-invalid", "why": "payload-mismatch", "key": nil})

	// The authorization header as sent (P3R4-COR-01, P3F4-5): base64 then the strict event reader of SNP-01, never a
	// lenient decoder that folds key case, keeps the last of two keys or reads a bad byte as U+FFFD.
	header := func(text []byte) AuthInput {
		a := in(nil, body)
		a.Header = nip98.AuthScheme + base64.StdEncoding.EncodeToString(text)
		return a
	}
	withContent := func(c string) []byte {
		raw := signedAuth(m, body, now, func(e *nip01.Event) { e.Content = c })
		var e nip01.Event
		_ = json.Unmarshal(raw, &e)
		t, _ := json.Marshal(&e)
		return t
	}
	swap := func(t []byte, from, to string) []byte {
		if bytes.Count(t, []byte(from)) != 1 {
			panic("snp07test: auth header text " + from)
		}
		return bytes.Replace(t, []byte(from), []byte(to), 1)
	}
	// An unreadable value is why header (P3F5-8, P3R5-UX-02): the encoding is at fault, not the key or the signature.
	badHeader := map[string]any{"code": "auth-invalid", "why": "header", "key": nil}
	add("header: the event as base64 of its text: accepted", header(withContent("")), map[string]any{"key": key, "code": nil})
	add("header: a case-variant key (content empty, Content the signed x): header",
		header(swap(withContent("x"), `"content":"x"`, `"content":"","Content":"x"`)), badHeader)
	add("header: content twice (the signed value last): header",
		header(swap(withContent("x"), `"content":"x"`, `"content":"","content":"x"`)), badHeader)
	add("header: a content byte FF (signed over U+FFFD): header",
		header(swap(withContent("\uFFFD"), "\uFFFD", "\xff")), badHeader)
	add("header: an overlong C0 AF in content (signed over U+FFFD U+FFFD): header",
		header(swap(withContent("\uFFFD\uFFFD"), "\uFFFD\uFFFD", "\xc0\xaf")), badHeader)
	unpadded := header(withContent(""))
	unpadded.Header = nip98.AuthScheme + base64.RawStdEncoding.EncodeToString(withContent(""))
	if strings.HasSuffix(header(withContent("")).Header, "=") {
		add("header: base64 without its padding: header", unpadded, badHeader)
	}
	broken := header(withContent(""))
	broken.Header = broken.Header[:40] + "\n" + broken.Header[40:]
	add("header: base64 with a line break inside: header", broken, badHeader)
	lower := header(withContent(""))
	lower.Header = "nostr " + strings.TrimPrefix(lower.Header, nip98.AuthScheme)
	add("header: the scheme written nostr: header", lower, badHeader)
	urlSafe := header(withContent(""))
	urlSafe.Header = nip98.AuthScheme + base64.URLEncoding.EncodeToString(withContent(""))
	if urlSafe.Header != header(withContent("")).Header {
		add("header: URL-safe base64: header", urlSafe, badHeader)
	}
	none := in(nil, body)
	none.Header = ""
	add("no authorization value at all: header", none, badHeader)
	// A readable event whose signature fails stays bad-sig.
	add("header: a readable event with a forged signature: bad-sig", header(func() []byte {
		var e nip01.Event
		_ = json.Unmarshal(withContent("x"), &e)
		e.Sig = e.Sig[:len(e.Sig)-2] + "00"
		t, _ := json.Marshal(&e)
		return t
	}()), map[string]any{"code": "auth-invalid", "why": "bad-sig", "key": nil})
}
