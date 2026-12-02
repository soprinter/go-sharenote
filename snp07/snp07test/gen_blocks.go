package snp07test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/soprinter/go-sharenote/v2/types"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// NSP keys of the fixture: the announcer, a receipt key it lists, and keys it does not.
var (
	Announcer   = Key("snp07test announcer")
	ReceiptKey  = Key("snp07test receipt key")
	OtherKey    = Key("snp07test unlisted key")
	OtherAnnoun = Key("snp07test other announcer")
	Operator    = Key("snp07test operator")
)

// remine rebuilds a submission's header over its coinbase and branch with version, time and prev, so it clears the
// parent's bits again.
func remine(t *snp07.Template, m *snp07v1.BlockSubmission, version int32, time uint32, prev [32]byte) {
	br := snp02.Branch{}
	for _, h := range m.CoinbaseBranch {
		br = append(br, h...)
	}
	root := br.Root(merkleOf(m.Coinbase), 0)
	h := mineHeader(version, prev, root, time, t.Bits, true)
	m.Header = bytes.Clone(h[:])
}

// NonCanonical is a submission's bytes that decode — under some protobuf parser — to a BlockSubmission but are not
// its canonical protobuf (SNP-07 §Blocks step 1, P3F4-1; P3R4-ATT-01, AUD-01): every one is block-malformed before
// the proof of work, never signed, and a report over any of them backs no false-refusal in any reader.
type NonCanonical struct {
	Name string
	Raw  []byte
}

// NonCanonicalOf returns the spellings of m that step 1 refuses: unknown fields (a varint, groups nested 100, 101 and
// 150 deep, a varint above 64 bits, field 19000 twice), a field written twice (header; coinbase with a broken copy
// first or last), fields out of number order, a length in an overlong varint — and canonical bytes past the list
// bounds (P3F5-6): 256 AuxCommits, 32 768 empty ones filling 64 KiB, 31 coinbase_branch hashes, an AuxCommit with 31.
func NonCanonicalOf(m *snp07v1.BlockSubmission) []NonCanonical {
	good, err := snp07.SubmissionBytes(m)
	if err != nil {
		panic(err)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	tag := func(n protowire.Number, t protowire.Type) []byte { return protowire.AppendTag(nil, n, t) }
	field := func(n protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(tag(n, protowire.BytesType), v)
	}
	groups := func(depth int) []byte {
		return cat(bytes.Repeat(tag(99, protowire.StartGroupType), depth), bytes.Repeat(tag(99, protowire.EndGroupType), depth))
	}
	brokenCB := append(bytes.Clone(m.GetCoinbase()), 0)
	withBroken := proto.Clone(m).(*snp07v1.BlockSubmission)
	withBroken.Coinbase = brokenCB
	brokenFirst, _ := snp07.SubmissionBytes(withBroken)
	// fields out of order: the second field (group) before the first (template_id)
	_, _, n1 := protowire.ConsumeField(good)
	_, _, n2 := protowire.ConsumeField(good[n1:])
	swapped := cat(good[n1:n1+n2], good[:n1], good[n1+n2:])
	// template_id's length as a two-byte varint
	id := m.GetTemplateId()
	overlong := cat(tag(1, protowire.BytesType), []byte{byte(len(id)) | 0x80, 0x00}, id, good[n1:])
	emptyAux := field(10, nil)
	fill := (snp07.MaxSubmission - len(good)) / len(emptyAux)
	branch31 := proto.Clone(m).(*snp07v1.BlockSubmission)
	for len(branch31.CoinbaseBranch) < snp07.MaxSubmissionBranch+1 {
		branch31.CoinbaseBranch = append(branch31.CoinbaseBranch, bytes.Repeat([]byte{0x11}, 32))
	}
	auxBranch31 := proto.Clone(m).(*snp07v1.BlockSubmission)
	for len(auxBranch31.Aux[0].CoinbaseBranch) < snp07.MaxSubmissionBranch+1 {
		auxBranch31.Aux[0].CoinbaseBranch = append(auxBranch31.Aux[0].CoinbaseBranch, bytes.Repeat([]byte{0x22}, 32))
	}
	canon := func(x *snp07v1.BlockSubmission) []byte {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(x)
		if err != nil {
			panic(err)
		}
		return raw
	}
	return []NonCanonical{
		{"256 AuxCommits (at most 255; canonical, past the bound)", cat(good, bytes.Repeat(emptyAux, snp07.MaxSubmissionAux+1-len(m.GetAux())))},
		{"32 768 empty AuxCommits filling 64 KiB (canonical, past the bound)", cat(good, bytes.Repeat(emptyAux, fill))},
		{"31 coinbase_branch hashes (at most 30)", canon(branch31)},
		{"an AuxCommit with 31 coinbase_branch hashes (at most 30)", canon(auxBranch31)},
		{"an unknown varint field appended", cat(good, tag(99, protowire.VarintType), []byte{1})},
		{"an unknown group nested 100 deep appended", cat(good, groups(100))},
		{"an unknown group nested 101 deep appended", cat(good, groups(101))},
		{"an unknown group nested 150 deep appended", cat(good, groups(150))},
		{"an unknown varint above 64 bits (ff x9 02) appended", cat(good, tag(99, protowire.VarintType), bytes.Repeat([]byte{0xff}, 9), []byte{0x02})},
		{"an unknown field 19000 written twice", cat(good, field(19000, nil), field(19000, nil))},
		{"the header written twice", cat(good, field(5, m.GetHeader()))},
		{"the coinbase twice, the right one first and a broken one last", cat(good, field(6, brokenCB))},
		{"the coinbase twice, a broken one first and the right one last", cat(brokenFirst, field(6, m.GetCoinbase()))},
		{"group before template_id (fields out of number order)", swapped},
		{"template_id's length as an overlong varint", overlong},
	}
}

func genBlocks(b *builder) {
	fx := New(Default)
	t := fx.Template
	blk := fx.Mine()
	tj := TemplateToJSON(t)
	sub := func(f func(m *snp07v1.BlockSubmission)) string {
		m := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
		if f != nil {
			f(m)
		}
		return wire(m)
	}
	add := func(name string, s string, w map[string]any) {
		b.add("block_checks", name, BlockCheckInput{Template: tj, Submission: s}, w)
	}
	both := []any{
		map[string]any{"chain": string(Parent), "reason": nil},
		map[string]any{"chain": string(Aux), "reason": nil},
	}
	_ = both
	add("honest: the parent and the aux chain, both to submit", sub(nil), map[string]any{"code": nil})
	add("larger than 64 KiB: refused before parsing, never signed", sub(func(m *snp07v1.BlockSubmission) {
		m.Aux[0].Coinbase = make([]byte, 70_000)
	}), map[string]any{"code": "block-malformed", "signable": false})
	add("a token the template was not issued with: template-unknown", sub(func(m *snp07v1.BlockSubmission) { m.Token = []byte("forged") }),
		map[string]any{"code": "template-unknown", "signable": false})
	add("another announcement: template-unknown", sub(func(m *snp07v1.BlockSubmission) { m.Announcement = Version2 }),
		map[string]any{"code": "template-unknown", "signable": false})
	add("a zchain_leaf of 31 bytes: block-malformed before the proof of work, never signed", sub(func(m *snp07v1.BlockSubmission) { m.ZchainLeaf = m.ZchainLeaf[:31] }),
		map[string]any{"code": "block-malformed", "signable": false})
	add("another template id: template-unknown", sub(func(m *snp07v1.BlockSubmission) { m.TemplateId = []byte("tpl-9999") }),
		map[string]any{"code": "template-unknown"})
	add("a header of 79 bytes: block-malformed before the proof of work, never signed", sub(func(m *snp07v1.BlockSubmission) { m.Header = m.Header[:79] }),
		map[string]any{"code": "block-malformed", "signable": false})
	add("a header that clears no target: target-not-met, never signed", sub(func(m *snp07v1.BlockSubmission) {
		var h snp02.Header
		copy(h[:], m.Header)
		w := mineHeader(h.Version(), h.PrevBlock(), h.MerkleRoot(), h.Time(), t.Bits, false)
		m.Header = w[:]
	}), map[string]any{"code": "target-not-met", "signable": false})
	add("header bits other than the template's: target-not-met", sub(func(m *snp07v1.BlockSubmission) {
		var h snp02.Header
		copy(h[:], m.Header)
		w := mineHeader(h.Version(), h.PrevBlock(), h.MerkleRoot(), h.Time(), 0x207ffffe, true)
		m.Header = w[:]
	}), map[string]any{"code": "target-not-met"})
	add("version outside version_mask: block-malformed, signable", sub(func(m *snp07v1.BlockSubmission) {
		remine(t, m, t.Version|0x40000000, t.Time, t.PrevBlock)
	}), map[string]any{"code": "block-malformed", "signable": true})
	add("version rolled within version_mask: accepted", sub(func(m *snp07v1.BlockSubmission) {
		remine(t, m, t.Version^int32(t.VersionMask&-t.VersionMask), t.Time, t.PrevBlock)
	}), map[string]any{"code": nil})
	add("time 601 s past the template's: block-malformed", sub(func(m *snp07v1.BlockSubmission) {
		remine(t, m, t.Version, t.Time+601, t.PrevBlock)
	}), map[string]any{"code": "block-malformed", "signable": true})
	add("time 600 s past the template's: accepted", sub(func(m *snp07v1.BlockSubmission) {
		remine(t, m, t.Version, t.Time+600, t.PrevBlock)
	}), map[string]any{"code": nil})
	add("prev_block other than the template's: block-malformed", sub(func(m *snp07v1.BlockSubmission) {
		remine(t, m, t.Version, t.Time, [32]byte{0xee})
	}), map[string]any{"code": "block-malformed", "signable": true})
	add("the coinbase does not reach the header's merkle root: block-malformed", sub(func(m *snp07v1.BlockSubmission) {
		m.Coinbase = append(bytes.Clone(m.Coinbase[:len(m.Coinbase)-1]), 1)
	}), map[string]any{"code": "block-malformed", "signable": true})
	add("fee output stripped by the client, re-mined: coinbase-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		_, _, tail := ParentParts(120, Outputs(Default.ParentValue, 0, PayoutParent, nil, false))
		cut := len(t.CoinbaseTail)
		m.Coinbase = append(bytes.Clone(m.Coinbase[:len(m.Coinbase)-cut]), tail...)
		remine(t, m, t.Version, t.Time, t.PrevBlock)
	}), map[string]any{"code": "coinbase-mismatch", "signable": true})
	add("another transaction set (another branch), re-mined: coinbase-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		m.CoinbaseBranch = [][]byte{bytes.Repeat([]byte{0xc1}, 32)}
		remine(t, m, t.Version, t.Time, t.PrevBlock)
	}), map[string]any{"code": "coinbase-mismatch", "signable": true})
	add("another extra-nonce, re-mined: accepted", sub(func(m *snp07v1.BlockSubmission) {
		at := len(t.CoinbaseHead) + snp02.CommitmentSize + len(t.CoinbaseMiddle)
		m.Coinbase = bytes.Clone(m.Coinbase)
		m.Coinbase[at] ^= 0xff
		remine(t, m, t.Version, t.Time, t.PrevBlock)
	}), map[string]any{"code": nil})
	add("another identity's job on the same template (another aux root): accepted", func() string {
		rec := Record()
		rec.Binding = bytes.Repeat([]byte{0xee}, 32)
		j, _ := snp07.NewJob(t, rec)
		cb, _ := j.Coinbase(make([]byte, 8))
		h := mineHeader(t.Version, t.PrevBlock, j.MerkleRoot(cb), t.Time, t.Bits, true)
		return wire(j.Submission(Group, cb, h))
	}(), map[string]any{"code": nil})
	add("an aux header not the template's: that chain alone aux-root-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		m.Aux[0].Header = bytes.Clone(m.Aux[0].Header)
		m.Aux[0].Header[79] ^= 1
	}), map[string]any{"code": nil, "chains": []any{
		map[string]any{"chain": string(Parent), "block": hx(blkHash(blk.Header)), "height": 120, "reason": nil},
		map[string]any{"chain": string(Aux), "block": hx(auxHash(t)), "height": 300, "reason": "aux-root-mismatch"}}})
	add("zchain_leaf not the one committed: the aux chain aux-root-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		m.ZchainLeaf = make([]byte, 32)
	}), map[string]any{"code": nil})
	add("the aux commit missing: aux-root-mismatch", sub(func(m *snp07v1.BlockSubmission) { m.Aux = nil }), map[string]any{"code": nil})
	// Step 2 bounds the AuxCommits by the template (P3F6-5): more than the template's is block-malformed before the
	// proof of work, never signed — an admitted parse is never larger than the template's own.
	add("the aux commit twice (two AuxCommits, the template has one): block-malformed at step 2, never signed", sub(func(m *snp07v1.BlockSubmission) { m.Aux = append(m.Aux, m.Aux[0]) }),
		map[string]any{"code": "block-malformed", "signable": false, "chains": []any{}})
	add("one AuxCommit naming a chain the template lacks, in place of the template's: aux-root-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		m.Aux[0] = &snp07v1.AuxCommit{Chain: "litecoin-regtest"}
	}), map[string]any{"code": nil})
	add("an aux coinbase not the template's: aux-root-mismatch", sub(func(m *snp07v1.BlockSubmission) {
		m.Aux[0].Coinbase = append(bytes.Clone(m.Aux[0].Coinbase), 0)
	}), map[string]any{"code": nil})
	for _, nc := range NonCanonicalOf(blk.Submission) {
		add("not a step-1 submission ("+nc.Name+"): block-malformed at step 1, never signed", hx(nc.Raw),
			map[string]any{"code": "block-malformed", "signable": false, "chains": []any{}})
	}
	// At the bounds, step 1 passes (P3F5-6): 255 AuxCommits pass step 1 and are refused at step 2, more than the
	// template's (P3F6-5); 30 coinbase_branch hashes reach step 4, which refuses the branch signed.
	add("255 AuxCommits (the step-1 bound): past step 1, more than the template's: block-malformed at step 2, never signed", sub(func(m *snp07v1.BlockSubmission) {
		for len(m.Aux) < snp07.MaxSubmissionAux {
			m.Aux = append(m.Aux, &snp07v1.AuxCommit{})
		}
	}), map[string]any{"code": "block-malformed", "signable": false, "chains": []any{}})
	add("30 coinbase_branch hashes (the bound): past step 1, refused at step 4 (signed)", sub(func(m *snp07v1.BlockSubmission) {
		for len(m.CoinbaseBranch) < snp07.MaxSubmissionBranch {
			m.CoinbaseBranch = append(m.CoinbaseBranch, bytes.Repeat([]byte{0x11}, 32))
		}
	}), map[string]any{"code": "block-malformed", "signable": true})
}

func blkHash(h snp02.Header) []byte {
	var id [32]byte
	sha256d(&id, h[:])
	return id[:]
}

func auxHash(t *snp07.Template) []byte { return blkHash(t.Aux[0].Header) }

// HonestReceipt is the receipt an honest NSP signs for the fixture's block: each chain accepted, delivered, at its
// tip + 1 when the request arrived.
func HonestReceipt(blk *Block, fx *Fixture) *snp07v1.SubmitReceipt {
	bc, _ := snp07.CheckBlock(fx.Template, fx.Registry, Algorithm, blk.Submission)
	rk, an, cl := XOnly(ReceiptKey), XOnly(Announcer), XOnly(Client)
	td := sha256.Sum256(fx.Template.Token)
	tdig, err := snp07.TemplateDigestOf(fx.Template)
	if err != nil {
		panic(err)
	}
	sdig, err := snp07.SubmissionDigest(blk.Submission)
	if err != nil {
		panic(err)
	}
	body := &snp07v1.ReceiptBody{InstanceId: "nsp1-a", ReceiptPubkey: rk[:], Announcer: an[:], Group: Group,
		Submitter: cl[:], TemplateId: fx.Template.ID, TokenDigest: td[:], ReceivedAt: ReceivedAt, JournalSeq: 42,
		TemplateDigest: tdig[:], SubmissionDigest: sdig[:]}
	for _, c := range bc.Chains {
		body.Chains = append(body.Chains, &snp07v1.ChainResult{Chain: string(c.Chain), Block: bytes.Clone(c.Block[:]),
			Height: c.Height, State: snp07v1.State_STATE_ACCEPTED, Delivered: true, TipHeight: c.Height - 1})
	}
	r, err := snp07.SignReceipt(body, ReceiptKey)
	if err != nil {
		panic(err)
	}
	return r
}

// SubmittedOf is what the client sent for blk on the fixture's template and its own check of it (OwnCheck).
func SubmittedOf(fx *Fixture, blk *Block) SubmittedJSON {
	cl, an, rk := XOnly(Client), XOnly(Announcer), XOnly(ReceiptKey)
	tdig, _ := snp07.TemplateDigestOf(fx.Template)
	sdig, _ := snp07.SubmissionDigest(blk.Submission)
	blocks, refusal := snp07.OwnCheck(fx.Template, fx.Registry, Algorithm, blk.Submission)
	s := SubmittedJSON{ReceiptPubkey: hx(rk[:]), Submitter: hx(cl[:]), Announcer: hx(an[:]), Group: Group, TemplateID: hx(fx.Template.ID),
		TemplateDigest: hx(tdig[:]), SubmissionDigest: hx(sdig[:]), Token: hx(fx.Template.Token), Refusal: refusal, SentAt: SentAt, AnsweredAt: AnsweredAt}
	for _, c := range blocks {
		s.Blocks = append(s.Blocks, SubmittedBlock{Chain: string(c.Chain), Block: hx(c.Block[:]), Height: c.Height, Reason: c.Reason})
	}
	return s
}

// ReceivedAt is the honest receipt's received_at (unix ms); the client sent at SentAt and got the answer at
// AnsweredAt, on the NSP's clock.
const (
	ReceivedAt = 1_800_000_000_500
	SentAt     = 1_800_000_000_480
	AnsweredAt = 1_800_000_000_530
)

// Service is the fixture's NSP service (the d of its kind:31725).
const Service = "nsp1"

func version(an *[32]byte, service, id string, at uint64, keys ...[32]byte) AnnouncedJSON {
	v := AnnouncedJSON{Announcer: hx(an[:]), Service: service, ID: id, CreatedAt: at, Groups: []string{Group}, ReceiptKeys: []string{}}
	for _, k := range keys {
		v.ReceiptKeys = append(v.ReceiptKeys, hx(k[:]))
	}
	return v
}

// AnnouncedVersions are the versions the fixture's announcer published: ReceiptKey listed in Version1, created at
// 1_799_999_000.
func AnnouncedVersions() []AnnouncedJSON {
	an, rk := XOnly(Announcer), XOnly(ReceiptKey)
	return []AnnouncedJSON{version(&an, Service, Version1, 1_799_999_000, rk)}
}

func genReceipts(b *builder) {
	fx := New(Default)
	blk := fx.Mine()
	honest := HonestReceipt(blk, fx)
	keys := AnnouncedVersions()
	an, rk := XOnly(Announcer), XOnly(ReceiptKey)
	submitted := SubmittedOf(fx, blk)
	add := func(name string, r *snp07v1.SubmitReceipt, k []AnnouncedJSON, s SubmittedJSON, valid, names string) {
		w := map[string]any{"valid": nil, "names": nil}
		if valid != "" {
			w["valid"] = valid
		}
		if names != "" {
			w["names"] = names
		}
		b.add("receipts", name, ReceiptInput{Receipt: ReceiptToJSON(r), Versions: k, Submitted: s}, w)
	}
	add("valid, naming the submission", honest, keys, submitted, "", "")
	alter := func(name string, f func(b *snp07v1.ReceiptBody)) {
		r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
		f(r.Body)
		add(name+": the signature no longer verifies", r, keys, submitted, "receipt-sig", "")
	}
	alter("instance_id altered", func(b *snp07v1.ReceiptBody) { b.InstanceId = "nsp1-b" })
	alter("received_at altered by 1 ms", func(b *snp07v1.ReceiptBody) { b.ReceivedAt++ })
	alter("journal_seq altered", func(b *snp07v1.ReceiptBody) { b.JournalSeq++ })
	alter("a chain's state altered (pending → accepted claim forged)", func(b *snp07v1.ReceiptBody) { b.Chains[0].State = snp07v1.State_STATE_PENDING })
	alter("a chain's delivered flag altered", func(b *snp07v1.ReceiptBody) { b.Chains[1].Delivered = false })
	alter("a chain's reason altered", func(b *snp07v1.ReceiptBody) { b.Chains[0].Reason = snp07.ReasonUntracked })
	alter("a chain's tip_height altered", func(b *snp07v1.ReceiptBody) { b.Chains[0].TipHeight++ })
	sigAlterShape := func(name string, f func(r *snp07v1.SubmitReceipt), valid, names string) {
		r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
		f(r)
		add(name, r, keys, submitted, valid, names)
	}
	sigAlterShape("template_digest altered: invalid, and names another template", func(r *snp07v1.SubmitReceipt) { r.Body.TemplateDigest[0] ^= 1 }, "receipt-sig", "receipt-other")
	sigAlterShape("template_digest of 31 bytes: no canonical encoding", func(r *snp07v1.SubmitReceipt) { r.Body.TemplateDigest = r.Body.TemplateDigest[:31] }, "receipt-shape", "receipt-other")
	sigAlterShape("submission_digest altered: invalid, and names another submission (P3F3-1)", func(r *snp07v1.SubmitReceipt) { r.Body.SubmissionDigest[0] ^= 1 }, "receipt-sig", "receipt-other")
	sigAlterShape("submission_digest of 31 bytes: no canonical encoding", func(r *snp07v1.SubmitReceipt) { r.Body.SubmissionDigest = r.Body.SubmissionDigest[:31] }, "receipt-shape", "receipt-other")
	sigAlter := func(name string, f func(b *snp07v1.ReceiptBody), names string) {
		r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
		f(r.Body)
		add(name, r, keys, submitted, "receipt-sig", names)
	}
	sigAlter("a chain's height altered: invalid, and not the template's height", func(b *snp07v1.ReceiptBody) { b.Chains[0].Height++ }, "receipt-other")
	{
		r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
		r.Body.Group = "other"
		add("group altered: no version of the announcer holds it (the key unlisted for it), and names another submission", r, keys, submitted, "receipt-key", "receipt-other")
	}
	sigAlter("submitter altered: invalid, and names another submission", func(b *snp07v1.ReceiptBody) { b.Submitter = bytes.Repeat([]byte{1}, 32) }, "receipt-other")
	sigAlter("template_id altered", func(b *snp07v1.ReceiptBody) { b.TemplateId = []byte("tpl-0002") }, "receipt-other")
	sigAlter("token_digest altered", func(b *snp07v1.ReceiptBody) { b.TokenDigest = make([]byte, 32) }, "receipt-other")
	sigAlter("a block hash altered", func(b *snp07v1.ReceiptBody) { b.Chains[0].Block = make([]byte, 32) }, "receipt-other")
	r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	r.Body.Chains[0], r.Body.Chains[1] = r.Body.Chains[1], r.Body.Chains[0]
	add("chains in another order: the canonical encoding sorts them, still valid", r, keys, submitted, "", "")
	forged := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	forged.Sig = bytes.Repeat([]byte{0x42}, 64)
	add("a forged signature", forged, keys, submitted, "receipt-sig", "")
	short := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	short.Sig = short.Sig[:63]
	add("a signature of 63 bytes", short, keys, submitted, "receipt-sig", "")
	dup := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	dup.Body.Chains = append(dup.Body.Chains, dup.Body.Chains[0])
	add("a chain listed twice: no canonical encoding", dup, keys, submitted, "receipt-shape", "receipt-other")
	long := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	long.Body.InstanceId = string(bytes.Repeat([]byte{'a'}, 65))
	add("an instance_id of 65 bytes: no canonical encoding", long, keys, submitted, "receipt-shape", "")

	// Key validity (P3F-2): the newest version of the announcer's service at received_at lists the key.
	signed := func(k func(*snp07v1.ReceiptBody), key *crypto.PrivateKey) *snp07v1.SubmitReceipt {
		body := proto.Clone(honest.Body).(*snp07v1.ReceiptBody)
		k(body)
		r, err := snp07.SignReceipt(body, key)
		if err != nil {
			panic(err)
		}
		return r
	}
	ok := XOnly(OtherKey)
	unlisted := signed(func(b *snp07v1.ReceiptBody) { b.ReceiptPubkey = ok[:] }, OtherKey)
	add("signed by a key no version lists: not valid, and not the called endpoint's key", unlisted, keys, submitted, "receipt-key", "receipt-other")
	// The receipt is the called endpoint's (P3F7-7, P3R7-AUD-01): the version lists two endpoints, the client called
	// the one with ReceiptKey, and the answer is signed with the other's key — valid, but it counts as missing.
	twoEndpoints := []AnnouncedJSON{version(&an, Service, Version1, 1_799_999_000, rk, ok)}
	otherEndpoint := signed(func(b *snp07v1.ReceiptBody) { b.ReceiptPubkey = ok[:] }, OtherKey)
	add("signed by another endpoint's key of the same version: valid, but counts as missing (not the called endpoint's key)", otherEndpoint, twoEndpoints, submitted, "", "receipt-other")
	calledOther := submitted
	calledOther.ReceiptPubkey = hx(ok[:])
	add("the client called the other endpoint, the receipt signed with the first's key: counts as missing", honest, twoEndpoints, calledOther, "", "receipt-other")
	add("the client called the other endpoint, the receipt signed with its key: names the submission", otherEndpoint, twoEndpoints, calledOther, "", "")
	add("the key listed only by a version created 1 ms after received_at… (created_at × 1000 > received_at)", honest,
		[]AnnouncedJSON{version(&an, Service, Version1, 1_800_000_001, rk)}, submitted, "receipt-key", "")
	add("the key listed by a version created at received_at's second (created_at × 1000 ≤ received_at)", honest,
		[]AnnouncedJSON{version(&an, Service, Version1, 1_800_000_000, rk)}, submitted, "", "")
	oa := XOnly(OtherAnnoun)
	add("the key listed by another announcer only", honest, []AnnouncedJSON{version(&oa, Service, Version1, 1_799_999_000, rk)},
		submitted, "receipt-key", "")
	dropped := []AnnouncedJSON{version(&an, Service, Version1, 1_799_999_000, rk), version(&an, Service, Version2, 1_799_999_500)}
	add("the key dropped by a newer version before received_at (a leaked key, back-dated after the drop): not valid", honest,
		dropped, submitted, "receipt-key", "")
	backdated := signed(func(b *snp07v1.ReceiptBody) { b.ReceivedAt = 1_799_999_400_000 }, ReceiptKey)
	bs := submitted
	bs.SentAt, bs.AnsweredAt = 1_799_999_399_990, 1_799_999_400_010
	add("the key dropped later: a receipt dated before the drop stays valid", backdated, dropped, bs, "", "")
	add("the key listed by the newest version of another service of the announcer holding the group: valid", honest,
		append(dropped, version(&an, "nsp2", "3333333333333333333333333333333333333333333333333333333333333333", 1_799_999_000, rk)),
		submitted, "", "")
	otherService := version(&an, "nsp2", "3333333333333333333333333333333333333333333333333333333333333333", 1_799_999_000, rk)
	otherService.Groups = []string{"scrypt-other"}
	add("the key dropped from the group's service, still listed by another service without the group: not valid (P3R2-ATT-10)", honest,
		append(dropped, otherService), submitted, "receipt-key", "")
	add("two versions at one created_at: the lower event id is the newer", honest,
		[]AnnouncedJSON{version(&an, Service, Version2, 1_799_999_000, rk), version(&an, Service, Version1, 1_799_999_000)},
		submitted, "receipt-key", "")

	// A refusal receipt: valid, and names the submission (it never backs a report: §Block report).
	ref := signed(func(b *snp07v1.ReceiptBody) {
		for _, c := range b.Chains {
			c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
		}
	}, ReceiptKey)
	add("a refusal receipt (coinbase-mismatch) the client's own check does not reproduce: valid, a false refusal", ref, keys, submitted, "", "false-refusal")
	genuine := submitted
	genuine.Refusal = snp07.CodeCoinbaseMismatch
	add("a refusal receipt (coinbase-mismatch) the client's own check reproduces: valid, names the submission", ref, keys, genuine, "", "")
	auxRef := signed(func(b *snp07v1.ReceiptBody) {
		b.Chains[1].State, b.Chains[1].Reason, b.Chains[1].Delivered = snp07v1.State_STATE_REJECTED, snp07.ReasonAuxRootMismatch, false
	}, ReceiptKey)
	add("aux-root-mismatch on the aux chain, the client's own check passes it: a false refusal", auxRef, keys, submitted, "", "false-refusal")
	auxGenuine := submitted
	auxGenuine.Blocks = append([]SubmittedBlock(nil), submitted.Blocks...)
	auxGenuine.Blocks[1].Reason = snp07.ReasonAuxRootMismatch
	add("aux-root-mismatch on the aux chain, the client's own check agrees: names the submission", auxRef, keys, auxGenuine, "", "")
	// The signed heights against the template (P3R2-AUD-05).
	hgt := func(name string, f func(c *snp07v1.ChainResult), names string) {
		add(name, signed(func(b *snp07v1.ReceiptBody) { f(b.Chains[0]) }, ReceiptKey), keys, submitted, "", names)
	}
	hgt("the parent's height signed + 1: counts as missing", func(c *snp07v1.ChainResult) { c.Height++; c.TipHeight++ }, "receipt-other")
	hgt("the parent's height signed − 1: counts as missing", func(c *snp07v1.ChainResult) { c.Height--; c.TipHeight-- }, "receipt-other")
	hgt("tip_height = height − 2 (below the template's parent): counts as missing", func(c *snp07v1.ChainResult) { c.TipHeight = c.Height - 2 }, "receipt-other")
	hgt("tip_height = height (the tip moved before the block arrived): names the submission", func(c *snp07v1.ChainResult) { c.TipHeight = c.Height }, "")
	unknown := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	unknown.Body.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	add("a body carrying an unknown field (99): no v1 encoding, not valid", unknown, keys, submitted, "receipt-shape", "")
	unknownChain := proto.Clone(honest).(*snp07v1.SubmitReceipt)
	unknownChain.Body.Chains[0].ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	add("a chain result carrying an unknown field (99): no v1 encoding, not valid", unknownChain, keys, submitted, "receipt-shape", "")
	// Under snp07-receipt-v1 a state is a v1 State (0-6) and a reason a v1 code or empty (P3F5-9): a value a feature
	// adds comes under a new tag. No v1 encoding exists, so the shape is refused before the signature is read.
	v1Only := func(name string, f func(c *snp07v1.ChainResult)) {
		r := proto.Clone(honest).(*snp07v1.SubmitReceipt)
		f(r.Body.Chains[0])
		add(name+": not of v1, no encoding (receipt-shape)", r, keys, submitted, "receipt-shape", "")
	}
	v1Only("a state of -1", func(c *snp07v1.ChainResult) { c.State = snp07v1.State(-1) })
	v1Only("a state of 7 (a value a feature would add)", func(c *snp07v1.ChainResult) { c.State = 7 })
	v1Only("a reason not of the v1 list (future-reason)", func(c *snp07v1.ChainResult) { c.Reason = "future-reason" })
	v1Only("a reason that is a refusal code but no reason (target-not-met)", func(c *snp07v1.ChainResult) { c.Reason = snp07.CodeTargetNotMet })

	// A valid receipt for another submission.
	other := submitted
	other.Submitter = hx(bytes.Repeat([]byte{7}, 32))
	add("a valid receipt replayed for another key's submission: counts as missing", honest, keys, other, "", "receipt-other")
	ot := submitted
	ot.Token = hx([]byte("other token"))
	add("a valid receipt for another token: counts as missing", honest, keys, ot, "", "receipt-other")
	osub := submitted
	osub.SubmissionDigest = hx(bytes.Repeat([]byte{9}, 32))
	add("a valid receipt for another submission of the same header (other bytes): counts as missing (P3F3-1)", honest, keys, osub, "", "receipt-other")
	ob := submitted
	ob.Blocks = ob.Blocks[:1]
	add("a valid receipt listing a chain the submission did not clear: counts as missing", honest, keys, ob, "", "receipt-other")
	omit := signed(func(b *snp07v1.ReceiptBody) { b.Chains = b.Chains[:1] }, ReceiptKey)
	add("a valid receipt omitting a cleared chain: counts as missing", omit, keys, submitted, "", "receipt-other")
	puppet := signed(func(b *snp07v1.ReceiptBody) { b.Announcer = oa[:] }, ReceiptKey)
	add("signed under a throw-away announcer listing the key: valid, but names another submission (P3R1-AUD-02)", puppet,
		append(keys, version(&oa, Service, Version1, 1_799_999_000, rk)), submitted, "", "receipt-other")
	og := submitted
	og.Group = "scrypt-other"
	add("a valid receipt for another group: counts as missing", honest, keys, og, "", "receipt-other")
	// received_at against the client's window [sent − 2 s, answered + 2 s] (P3R1-AUD-03).
	win := func(name string, sent, answered uint64, names string) {
		s := submitted
		s.SentAt, s.AnsweredAt = sent, answered
		add(name, honest, keys, s, "", names)
	}
	win("received_at = sent − 2 s: counts", ReceivedAt+2000, ReceivedAt+2100, "")
	win("received_at = sent − 2 s − 1 ms: counts as missing", ReceivedAt+2001, ReceivedAt+2100, "receipt-time")
	win("received_at = answered + 2 s: counts", ReceivedAt-2100, ReceivedAt-2000, "")
	win("received_at = answered + 2 s + 1 ms: counts as missing", ReceivedAt-2100, ReceivedAt-2001, "receipt-time")

	genReports(b, fx, blk, honest, keys)
	genReportContent(b, fx, blk, honest, keys)
}

func reportEvent(r *snp07v1.SubmitReceipt, parent []byte, aux []*snp07v1.ChainHeader, claims map[types.ChainID]string, signer *crypto.PrivateKey, f func(*nip01.Event)) json.RawMessage {
	return reportEventOf(&snp07v1.BlockReport{Receipt: r, Parent: &snp07v1.ChainHeader{Chain: string(Parent), Header: parent}, Aux: aux}, claims, signer, f)
}

func reportEventOf(rep *snp07v1.BlockReport, claims map[types.ChainID]string, signer *crypto.PrivateKey, f func(*nip01.Event)) json.RawMessage {
	ev, err := snp07.NewBlockReportOf(rep, claims, time.Unix(1_800_100_000, 0))
	if err != nil {
		ev = &nip01.Event{Kind: snp07.KindBlockReport, CreatedAt: 1_800_100_000, Tags: [][]string{{"claim", string(Parent), "lost"}}}
	}
	if f != nil {
		f(ev)
	}
	if err := ev.Sign(Hex(signer)); err != nil {
		panic(err)
	}
	raw, _ := json.Marshal(ev)
	return raw
}

func genReports(b *builder, fx *Fixture, blk *Block, honest *snp07v1.SubmitReceipt, keys []AnnouncedJSON) {
	proof, err := blk.Job.AuxPoW(fx.Registry, Aux, blk.Coinbase, blk.Header)
	if err != nil {
		panic(err)
	}
	auxH := []*snp07v1.ChainHeader{{Chain: string(Aux), Header: bytes.Clone(fx.Template.Aux[0].Header[:]), Auxpow: proof}}
	both := func(c string) map[types.ChainID]string { return map[types.ChainID]string{Parent: c, Aux: c} }
	one := func(chain types.ChainID, c string) map[types.ChainID]string {
		return map[types.ChainID]string{chain: c}
	}
	add := func(name string, ev json.RawMessage, k []AnnouncedJSON, valid bool, w map[string]any) {
		if w == nil {
			w = map[string]any{}
		}
		w["valid"] = valid
		b.add("reports", name, ReportInput{Event: ev, Versions: k}, w)
	}
	add("withheld on both chains, signed by the submitter key: valid, names the miner", reportEvent(honest, blk.Header[:], auxH, both(snp07.ClaimWithheld), Client, nil), keys, true,
		map[string]any{"author_is_submitter": true, "claims": []any{
			map[string]any{"chain": string(Aux), "claim": "withheld"}, map[string]any{"chain": string(Parent), "claim": "withheld"}}})
	add("late on the parent only, signed by another key: valid, the author not the miner", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Miner, nil), keys, true,
		map[string]any{"author_is_submitter": false, "claims": []any{map[string]any{"chain": string(Parent), "claim": "late"}}})
	add("withheld on the aux chain only: valid", reportEvent(honest, blk.Header[:], auxH, one(Aux, snp07.ClaimWithheld), Client, nil), keys, true, nil)
	// Claims of a newer version (P3R3-EXT-01, P3F3-9): not counted, shown as unknown, never deciding validity alone.
	claimAs := func(chain types.ChainID, v string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			for _, t := range e.Tags {
				if t[0] == "claim" && t[1] == string(chain) {
					t[2] = v
				}
			}
		}
	}
	add("a claim of a newer version alone (lost): unknown-version, not valid", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client,
		claimAs(Parent, "lost")), keys, false, map[string]any{"unknown_version": true, "why": "claim-version"})
	add("a known claim and one of a newer version on the other chain: valid, the unknown one shown, not counted",
		reportEvent(honest, blk.Header[:], auxH, both(snp07.ClaimWithheld), Client, claimAs(Aux, "lost")), keys, true,
		map[string]any{"claims": []any{map[string]any{"chain": string(Parent), "claim": "withheld"}},
			"unknown_claims": []any{map[string]any{"chain": string(Aux), "claim": "lost"}}})
	add("a claim of a newer version twice on one chain: not valid", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", string(Aux), "lost"}, []string{"claim", string(Aux), "lost"})
	}), keys, false, map[string]any{"unknown_version": false})
	add("a known claim and one of a newer version on one chain: not valid (one claim per chain)", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", string(Parent), "lost"})
	}), keys, false, nil)
	add("a claim of a newer version on a chain not in the receipt: not valid", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", "litecoin-regtest", "lost"})
	}), keys, false, nil)
	add("a claim tag of two elements: not valid", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", string(Aux)})
	}), keys, false, nil)
	add("a claim tag of four elements: not valid (exactly three, P3F4-9)", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		for i, t := range e.Tags {
			if t[0] == "claim" {
				e.Tags[i] = append(t, "qualifier")
			}
		}
	}), keys, false, map[string]any{"why": "report"})
	// x exactly three elements, p exactly two (P3R5-EXT-03, PAR-04): no further element a v1 reader would ignore.
	grown := func(tag string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			for i, t := range e.Tags {
				if t[0] == tag {
					e.Tags[i] = append(t, "extra")
					return
				}
			}
		}
	}
	add("an x tag of four elements: not valid (exactly three)", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, grown("x")), keys, false,
		map[string]any{"why": "report"})
	add("a p tag of three elements: not valid (exactly two)", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, grown("p")), keys, false,
		map[string]any{"why": "report"})
	add("a claim of a newer version alone, on a chain not in the receipt: unknown-version, decided from the tags before the content", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		e.Tags = slices.DeleteFunc(e.Tags, func(t []string) bool { return t[0] == "claim" })
		e.Tags = append(e.Tags, []string{"claim", "litecoin-regtest", "lost"})
	}), keys, false, map[string]any{"unknown_version": true, "why": "claim-version"})
	add("no claim", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, func(e *nip01.Event) {
		e.Tags = slices.DeleteFunc(e.Tags, func(t []string) bool { return t[0] == "claim" })
	}), keys, false, nil)
	add("two claims on one chain", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", string(Parent), "withheld"})
	}), keys, false, nil)
	add("a claim on a chain not in the receipt", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"claim", "litecoin-regtest", "withheld"})
	}), keys, false, nil)
	add("an x tag missing", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, func(e *nip01.Event) {
		e.Tags = slices.DeleteFunc(e.Tags, func(t []string) bool { return t[0] == "x" && t[1] == string(Aux) })
	}), keys, false, nil)
	add("p not the receipt's announcer", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, func(e *nip01.Event) {
		o := XOnly(OtherAnnoun)
		e.Tags[0][1] = hx(o[:])
	}), keys, false, nil)
	add("the receipt not valid (its key unlisted)", reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, nil), nil, false, nil)
	bad := blk.Header
	bad[76] ^= 1
	add("a parent header that does not hash to the receipt's block", reportEvent(honest, bad[:], auxH, one(Parent, snp07.ClaimLate), Client, nil), keys, false, nil)
	add("the aux header missing", reportEvent(honest, blk.Header[:], nil, one(Parent, snp07.ClaimLate), Client, nil), keys, false, nil)
	ev := reportEvent(honest, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, nil)
	var e nip01.Event
	_ = json.Unmarshal(ev, &e)
	e.Content = e.Content[:len(e.Content)-2] + " }"
	tampered, _ := json.Marshal(&e)
	add("content altered after signing (event id no longer matches)", tampered, keys, false, nil)

	// The aux evidence (P3R1-AUD-05): the AuxPoW links the aux block to the report's parent header.
	noProof := []*snp07v1.ChainHeader{{Chain: string(Aux), Header: bytes.Clone(fx.Template.Aux[0].Header[:])}}
	add("an aux header without its AuxPoW proof", reportEvent(honest, blk.Header[:], noProof, one(Aux, snp07.ClaimWithheld), Client, nil), keys, false, nil)
	otherParent := mineHeader(blk.Header.Version(), blk.Header.PrevBlock(), [32]byte{0x99}, blk.Header.Time(), fx.Template.Bits, true)
	stray, _ := blk.Job.AuxPoW(fx.Registry, Aux, blk.Coinbase, otherParent)
	add("an AuxPoW over another parent header (any old high-work header)", reportEvent(honest, blk.Header[:],
		[]*snp07v1.ChainHeader{{Chain: string(Aux), Header: auxH[0].Header, Auxpow: stray}}, one(Aux, snp07.ClaimWithheld), Client, nil), keys, false, nil)
	broken := bytes.Clone(proof)
	broken[len(blk.Coinbase)+40] ^= 1 // a hash of the coinbase branch
	add("an AuxPoW whose coinbase branch misses the parent's merkle root", reportEvent(honest, blk.Header[:],
		[]*snp07v1.ChainHeader{{Chain: string(Aux), Header: auxH[0].Header, Auxpow: broken}}, one(Aux, snp07.ClaimWithheld), Client, nil), keys, false, nil)

	// The receipt must back the claim (P3R1-AUD-01).
	resign := func(f func(*snp07v1.ReceiptBody)) *snp07v1.SubmitReceipt {
		body := proto.Clone(honest.Body).(*snp07v1.ReceiptBody)
		f(body)
		r, err := snp07.SignReceipt(body, ReceiptKey)
		if err != nil {
			panic(err)
		}
		return r
	}
	refused := resign(func(b *snp07v1.ReceiptBody) {
		for _, c := range b.Chains {
			c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
		}
	})
	add("withheld over a refusal receipt (coinbase-mismatch): not valid", reportEvent(refused, blk.Header[:], auxH, both(snp07.ClaimWithheld), Client, nil), keys, false,
		map[string]any{"claim_backed": false})
	add("late over a refusal receipt: not valid", reportEvent(refused, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, nil), keys, false,
		map[string]any{"claim_backed": false})
	auxRefused := resign(func(b *snp07v1.ReceiptBody) {
		b.Chains[1].State, b.Chains[1].Reason, b.Chains[1].Delivered = snp07v1.State_STATE_REJECTED, snp07.ReasonAuxRootMismatch, false
	})
	add("withheld on an aux-root-mismatch chain: not valid", reportEvent(auxRefused, blk.Header[:], auxH, one(Aux, snp07.ClaimWithheld), Client, nil), keys, false,
		map[string]any{"claim_backed": false})
	add("withheld on the parent of that receipt (accepted, delivered): valid", reportEvent(auxRefused, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, nil), keys, true, nil)
	pending := resign(func(b *snp07v1.ReceiptBody) {
		b.Chains[0].State, b.Chains[0].Delivered = snp07v1.State_STATE_PENDING, false
	})
	add("withheld on a chain pending and not delivered (the withholding case, P3F2-4): valid", reportEvent(pending, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, nil), keys, true, nil)
	add("late on a chain pending and not delivered, at its tip + 1: valid", reportEvent(pending, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, nil), keys, true, nil)
	pendingSent := resign(func(b *snp07v1.ReceiptBody) { b.Chains[0].State = snp07v1.State_STATE_PENDING })
	add("withheld on a chain pending and delivered: valid", reportEvent(pendingSent, blk.Header[:], auxH, one(Parent, snp07.ClaimWithheld), Client, nil), keys, true, nil)
	behind := resign(func(b *snp07v1.ReceiptBody) { b.Chains[0].TipHeight = b.Chains[0].Height })
	add("late on a block already behind the NSP's tip when it arrived: not valid", reportEvent(behind, blk.Header[:], auxH, one(Parent, snp07.ClaimLate), Client, nil), keys, false,
		map[string]any{"claim_backed": false})
	// withheld — and late, backed exactly like it (P3F6-3, P3R6-COR-01, ATT-05) — only on a pending or accepted answer
	// with no reason at the NSP's tip + 1 (P3R3-ATT-02, P3F3-2).
	notWithheld := func(name string, f func(*snp07v1.ChainResult)) {
		r := resign(func(b *snp07v1.ReceiptBody) { f(b.Chains[0]) })
		for _, claim := range []string{snp07.ClaimWithheld, snp07.ClaimLate} {
			add(claim+" over "+name+": not valid", reportEvent(r, blk.Header[:], auxH, one(Parent, claim), Client, nil), keys, false,
				map[string]any{"claim_backed": false, "why": "report-claim"})
		}
	}
	notWithheld("a stale answer (stale on arrival)", func(c *snp07v1.ChainResult) { c.State = snp07v1.State_STATE_STALE })
	notWithheld("a stale, not-delivered answer", func(c *snp07v1.ChainResult) {
		c.State, c.Reason, c.Delivered = snp07v1.State_STATE_STALE, snp07.ReasonNotDelivered, false
	})
	notWithheld("a rejected, node-rejected answer", func(c *snp07v1.ChainResult) {
		c.State, c.Reason = snp07v1.State_STATE_REJECTED, snp07.ReasonNodeRejected
	})
	notWithheld("an orphaned answer (lost a race after it was accepted)", func(c *snp07v1.ChainResult) { c.State = snp07v1.State_STATE_ORPHANED })
	notWithheld("a matured answer", func(c *snp07v1.ChainResult) { c.State = snp07v1.State_STATE_MATURED })
	notWithheld("an accepted answer with the reason untracked", func(c *snp07v1.ChainResult) { c.Reason = snp07.ReasonUntracked })
	notWithheld("a pending, not-delivered answer with the reason untracked", func(c *snp07v1.ChainResult) {
		c.State, c.Delivered, c.Reason = snp07v1.State_STATE_PENDING, false, snp07.ReasonUntracked
	})
	notWithheld("a pending, not-delivered answer with the reason node-rejected", func(c *snp07v1.ChainResult) {
		c.State, c.Delivered, c.Reason = snp07v1.State_STATE_PENDING, false, snp07.ReasonNodeRejected
	})
	notWithheld("an unspecified answer", func(c *snp07v1.ChainResult) { c.State, c.Delivered = snp07v1.State_STATE_UNSPECIFIED, false })
	notWithheld("an accepted answer behind the NSP's tip (tip_height = height)", func(c *snp07v1.ChainResult) { c.TipHeight = c.Height })
	notWithheld("a pending answer two behind the NSP's tip (tip_height = height + 1)", func(c *snp07v1.ChainResult) {
		c.State, c.TipHeight = snp07v1.State_STATE_PENDING, c.Height+1
	})

	// False refusals (P3F3-1): the receipt binds the template (template_digest) and the submission bytes it refused
	// (submission_digest); the report carries both and the reader re-runs the NSP's check on them.
	subBytes := func(m *snp07v1.BlockSubmission) []byte {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			panic(err)
		}
		return raw
	}
	ct := snp07.CheckedTemplateOf(fx.Template)
	good := subBytes(blk.Submission)
	withSub := func(r *snp07v1.SubmitReceipt, tpl *snp07v1.CheckedTemplate, sub []byte, hdr snp02.Header, aux []*snp07v1.ChainHeader) *snp07v1.BlockReport {
		return &snp07v1.BlockReport{Receipt: r, Parent: &snp07v1.ChainHeader{Chain: string(Parent), Header: bytes.Clone(hdr[:])}, Aux: aux,
			Template: tpl, Submission: sub}
	}
	notBacked := map[string]any{"claim_backed": false, "why": "report-claim"}
	add("false-refusal on the parent: a coinbase-mismatch over the very bytes received, the re-run passes: valid", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, true, map[string]any{"claims": []any{map[string]any{"chain": string(Parent), "claim": "false-refusal"}}})
	add("false-refusal on both chains of a parent refusal: valid", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		both(snp07.ClaimFalseRefusal), Client, nil), keys, true, nil)
	add("false-refusal without the template and the submission: not backed", reportEvent(refused, blk.Header[:], auxH, one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	add("false-refusal with the template but no submission: not backed", reportEventOf(withSub(refused, ct, nil, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	add("false-refusal with the submission but no template: not backed", reportEventOf(withSub(refused, nil, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	otherTpl := proto.Clone(ct).(*snp07v1.CheckedTemplate)
	otherTpl.CoinbaseTail = append(bytes.Clone(otherTpl.CoinbaseTail[:len(otherTpl.CoinbaseTail)-4]), 0, 0, 0, 1)
	add("false-refusal with a template not the receipt's template_digest: not backed", reportEventOf(withSub(refused, otherTpl, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	otherAux := proto.Clone(ct).(*snp07v1.CheckedTemplate)
	otherAux.Aux[0].Handle = []byte("another aux handle")
	add("false-refusal with a template whose AuxCommit differs (the digest covers the aux part): not backed", reportEventOf(withSub(refused, otherAux, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	resent := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	resent.Handle = []byte("another handle")
	add("false-refusal with a submission not the receipt's submission_digest: not backed", reportEventOf(withSub(refused, ct, subBytes(resent), blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	add("false-refusal on a chain not refused (accepted, delivered): not backed", reportEventOf(withSub(honest, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	big := make([]byte, snp07.MaxSubmission+1)
	add("a submission past 64 KiB: not valid (a cheap check)", reportEventOf(withSub(refused, ct, big, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, map[string]any{"claim_backed": true, "why": "report"})
	add("false-refusal with an unknown key in the template: dropped before the digest, valid (P3R3-EXT-03)", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, func(e *nip01.Event) {
			if strings.Count(e.Content, `"template":{`) != 1 {
				panic("report content: template")
			}
			e.Content = strings.Replace(e.Content, `"template":{`, `"template":{"zz":1,`, 1)
		}), keys, true, nil)
	add("false-refusal on the aux chain: aux-root-mismatch over the very bytes received, the re-run passes: valid", reportEventOf(withSub(auxRefused, ct, good, blk.Header, auxH),
		one(Aux, snp07.ClaimFalseRefusal), Client, nil), keys, true, nil)
	add("false-refusal on an aux-root-mismatch chain with only its AuxPoW: not backed (P3R3-ATT-01)", reportEvent(auxRefused, blk.Header[:], auxH, one(Aux, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)

	// A manufactured refusal (P3R3-ATT-01, P3R3-AUD-01): the client sends a broken submission of the real header, the
	// honest NSP refuses it with a signed receipt over those bytes, the client resubmits the right bytes. Neither the
	// right bytes (another submission_digest) nor the broken ones (the re-run reproduces the refusal) back the claim.
	manufactured := func(name string, broken func(*snp07v1.BlockSubmission), code string, accused types.ChainID) {
		m := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
		broken(m)
		bc, ref := snp07.CheckBlock(fx.Template, fx.Registry, Algorithm, m)
		bad := subBytes(m)
		d := sha256.Sum256(bad)
		r := resign(func(b *snp07v1.ReceiptBody) {
			b.SubmissionDigest = d[:]
			for _, c := range b.Chains {
				if ref != nil {
					c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, ref.Code, false
				}
			}
			for _, x := range bc.Chains {
				for _, c := range b.Chains {
					if c.Chain == string(x.Chain) && x.Reason != "" {
						c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, x.Reason, false
					}
				}
			}
		})
		var got string
		for _, c := range r.Body.Chains {
			if c.Chain == string(accused) {
				got = c.Reason
			}
		}
		if got != code || (ref != nil) != (accused == Parent) || (ref != nil && !ref.Signable()) {
			panic("snp07test: manufactured refusal " + name + ": " + got)
		}
		add("manufactured refusal ("+name+", "+code+"), the report carrying the right bytes resubmitted after: not backed",
			reportEventOf(withSub(r, ct, good, blk.Header, auxH), one(accused, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
		add("manufactured refusal ("+name+", "+code+"), the report carrying the broken bytes refused: not backed (the re-run reproduces it)",
			reportEventOf(withSub(r, ct, bad, blk.Header, auxH), one(accused, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	}
	manufactured("a wrong coinbase branch", func(m *snp07v1.BlockSubmission) {
		m.CoinbaseBranch = append(m.CoinbaseBranch, bytes.Repeat([]byte{0x11}, 32))
	}, snp07.CodeBlockMalformed, Parent)
	manufactured("a coinbase byte changed", func(m *snp07v1.BlockSubmission) {
		m.Coinbase = append(bytes.Clone(m.Coinbase[:len(m.Coinbase)-1]), m.Coinbase[len(m.Coinbase)-1]^1)
	}, snp07.CodeBlockMalformed, Parent)
	manufactured("a wrong zchain_leaf", func(m *snp07v1.BlockSubmission) {
		m.ZchainLeaf = bytes.Clone(m.ZchainLeaf)
		m.ZchainLeaf[0] ^= 1
	}, snp07.ReasonAuxRootMismatch, Aux)
	manufactured("an AuxCommit altered", func(m *snp07v1.BlockSubmission) {
		m.Aux[0].Coinbase = append(bytes.Clone(m.Aux[0].Coinbase), 0)
	}, snp07.ReasonAuxRootMismatch, Aux)
	manufactured("the AuxCommit omitted", func(m *snp07v1.BlockSubmission) { m.Aux = nil }, snp07.ReasonAuxRootMismatch, Aux)

	// Bytes that are not the canonical BlockSubmission (P3F4-1): one parse for every reader, so a receipt over any of
	// them — which a conforming NSP never signs — backs no false-refusal, whatever the bytes decode to.
	for _, nc := range NonCanonicalOf(blk.Submission) {
		d := sha256.Sum256(nc.Raw)
		r := resign(func(b *snp07v1.ReceiptBody) {
			b.SubmissionDigest = d[:]
			for _, c := range b.Chains {
				c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
			}
		})
		add("false-refusal over submission bytes that are not the canonical protobuf ("+nc.Name+"): not backed",
			reportEventOf(withSub(r, ct, nc.Raw, blk.Header, auxH), one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)
	}
	add("false-refusal with parent.chain not the template's chain: not valid (the re-run's algorithm is the template's chain's)",
		reportEventOf(withSub(refused, ct, good, blk.Header, auxH), one(Parent, snp07.ClaimFalseRefusal), Client, func(e *nip01.Event) {
			e.Content = strings.Replace(e.Content, `"parent":{"chain":"`+string(Parent)+`"`, `"parent":{"chain":"`+string(Aux)+`"`, 1)
		}), keys, false, map[string]any{"why": "report", "claim_backed": true})
	add("false-refusal with an AuxCommit.scheme name this reader lacks in the template: dropped, the template has no v1 digest: not backed (P3F4-9)",
		reportEventOf(withSub(refused, ct, good, blk.Header, auxH), one(Parent, snp07.ClaimFalseRefusal), Client, func(e *nip01.Event) {
			if strings.Count(e.Content, `"scheme":"MERGE_SCHEME_AUXPOW"`) != 1 {
				panic("report content: template scheme")
			}
			e.Content = strings.Replace(e.Content, `"scheme":"MERGE_SCHEME_AUXPOW"`, `"scheme":"MERGE_SCHEME_V9"`, 1)
		}), keys, false, notBacked)
	// The list bounds of the content, cheap checks before any entry is read (P3F4-8).
	grow := func(key string, n int, at func(map[string]any) map[string]any) func(*nip01.Event) {
		return func(e *nip01.Event) {
			var c map[string]any
			if err := json.Unmarshal([]byte(e.Content), &c); err != nil {
				panic(err)
			}
			o := at(c)
			l := o[key].([]any)
			for len(l) < n {
				l = append(l, l[0])
			}
			o[key] = l
			raw, _ := json.Marshal(c)
			e.Content = string(raw)
		}
	}
	top := func(c map[string]any) map[string]any { return c }
	tpl := func(c map[string]any) map[string]any { return c["template"].(map[string]any) }
	bodyOf := func(c map[string]any) map[string]any { return c["receipt"].(map[string]any)["body"].(map[string]any) }
	tooMany := map[string]any{"why": "report", "claim_backed": true}
	add("content: 256 aux headers (at most 255): not valid, a cheap check", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, grow("aux", 256, top)), keys, false, tooMany)
	add("content: 256 receipt chains (at most 255): not valid, a cheap check", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, grow("chains", 256, bodyOf)), keys, false, tooMany)
	add("content: 256 template AuxCommits (at most 255): not valid, a cheap check", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, grow("aux", 256, tpl)), keys, false, tooMany)
	add("content: a template coinbase_branch of 31 hashes (at most 30): not valid, a cheap check", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, grow("coinbase_branch", 31, tpl)), keys, false, tooMany)
	add("content: a template aux_branch of 31 hashes (at most 30): not valid, a cheap check", reportEventOf(withSub(refused, ct, good, blk.Header, auxH),
		one(Parent, snp07.ClaimFalseRefusal), Client, grow("aux_branch", 31, tpl)), keys, false, tooMany)

	// A genuine coinbase-mismatch: the client stripped the fee output and re-mined.
	stripped := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	{
		_, _, tail := ParentParts(120, Outputs(Default.ParentValue, 0, PayoutParent, nil, false))
		cut := len(fx.Template.CoinbaseTail)
		stripped.Coinbase = append(bytes.Clone(stripped.Coinbase[:len(stripped.Coinbase)-cut]), tail...)
		remine(fx.Template, stripped, fx.Template.Version, fx.Template.Time, fx.Template.PrevBlock)
	}
	var sh snp02.Header
	copy(sh[:], stripped.Header)
	bc, ref2 := snp07.CheckBlock(fx.Template, fx.Registry, Algorithm, stripped)
	if ref2 == nil || ref2.Code != snp07.CodeCoinbaseMismatch {
		panic("snp07test: the stripped submission is not a coinbase-mismatch")
	}
	strippedBytes := subBytes(stripped)
	sd := sha256.Sum256(strippedBytes)
	trueRef := resign(func(b *snp07v1.ReceiptBody) {
		b.SubmissionDigest = sd[:]
		b.Chains = nil
		for _, c := range bc.Chains {
			b.Chains = append(b.Chains, &snp07v1.ChainResult{Chain: string(c.Chain), Block: bytes.Clone(c.Block[:]), Height: c.Height,
				State: snp07v1.State_STATE_REJECTED, Reason: snp07.CodeCoinbaseMismatch, TipHeight: c.Height - 1})
		}
	})
	sproof, err := blk.Job.AuxPoW(fx.Registry, Aux, stripped.Coinbase, sh)
	if err != nil {
		panic(err)
	}
	sAux := []*snp07v1.ChainHeader{{Chain: string(Aux), Header: bytes.Clone(fx.Template.Aux[0].Header[:]), Auxpow: sproof}}
	add("false-refusal over a coinbase-mismatch the re-run reproduces (fee output stripped): not backed",
		reportEventOf(withSub(trueRef, ct, strippedBytes, sh, sAux), one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)

	// One AuxCommit more than the template's (P3F7-6, P3R7-COR-02): the re-run includes step 2's aux-count bound, so it
	// gives block-malformed — the NSP's signed block-malformed is reproduced, never disproved: not backed.
	extra := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	strayAux := proto.Clone(extra.GetAux()[0]).(*snp07v1.AuxCommit)
	strayAux.Chain = "stray-regtest"
	extra.Aux = append(extra.Aux, strayAux)
	if _, r := snp07.CheckBlock(fx.Template, fx.Registry, Algorithm, extra); r == nil || r.Code != snp07.CodeBlockMalformed || r.Signable() {
		panic("snp07test: an extra AuxCommit is not an unsigned block-malformed")
	}
	extraBytes := subBytes(extra)
	xd := sha256.Sum256(extraBytes)
	extraRef := resign(func(b *snp07v1.ReceiptBody) {
		b.SubmissionDigest = xd[:]
		for _, c := range b.Chains {
			c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeBlockMalformed, false
		}
	})
	add("false-refusal over a signed block-malformed on a submission with one AuxCommit more than the template's: the re-run applies step 2's aux bound, not backed (P3F7-6)",
		reportEventOf(withSub(extraRef, ct, extraBytes, blk.Header, auxH), one(Parent, snp07.ClaimFalseRefusal), Client, nil), keys, false, notBacked)

	// A receipt the NSP signed claiming a chain whose bits the parent proof of work does not meet.
	hard := proto.Clone(honest.Body).(*snp07v1.ReceiptBody)
	h := fx.Template.Aux[0].Header
	hardHdr := snp02.NewHeader(h.Version(), h.PrevBlock(), h.MerkleRoot(), h.Time(), 0x1d00ffff, h.Nonce())
	hard.Chains[1].Block = blkHash(hardHdr)
	r, _ := snp07.SignReceipt(hard, ReceiptKey)
	add("an aux header whose bits the parent proof of work does not meet", reportEvent(r, blk.Header[:],
		[]*snp07v1.ChainHeader{{Chain: string(Aux), Header: hardHdr[:], Auxpow: proof}}, one(Aux, snp07.ClaimWithheld), Client, nil), keys, false, nil)

	// Counting (P3F2-4, P3F4-3, P3F5-2, P3F5-3): by distinct (announcer, chain, block), never by event or receipt. A
	// withheld or late claim is an accusation only over a pending, not-delivered answer that a later receipt for the
	// same submission, received at least 5 s on, still answers so, and whose block the reader's main chain does not
	// hold; over an accepted or said-delivered answer it is "handed on", without the later receipt "unconfirmed",
	// with an unknown chain view "unverified", a block in the main chain "landed" — each tallied apart and never an
	// accusation. Each block keeps its strongest standing, whichever report came first.
	an := XOnly(Announcer)
	heldAt := func(dt uint64, f func(*snp07v1.ChainResult)) *snp07v1.SubmitReceipt {
		return resign(func(b *snp07v1.ReceiptBody) {
			for _, c := range b.Chains {
				c.State, c.Delivered = snp07v1.State_STATE_PENDING, false
				if f != nil {
					f(c)
				}
			}
			b.ReceivedAt += dt
			b.JournalSeq += dt
		})
	}
	withholding := heldAt(0, nil)
	later := heldAt(300, nil) // a resubmission 300 ms on: its own receipt, too soon to confirm
	held5 := heldAt(snp07.LaterReceiptGap, nil)
	held5b := heldAt(snp07.LaterReceiptGap+300, nil)
	pr := func(r, l *snp07v1.SubmitReceipt) *snp07v1.BlockReport {
		return &snp07v1.BlockReport{Receipt: r, LaterReceipt: l, Parent: &snp07v1.ChainHeader{Chain: string(Parent), Header: bytes.Clone(blk.Header[:])}, Aux: auxH}
	}
	view := func(landed string, chains ...types.ChainID) []LandedJSON {
		out := []LandedJSON{}
		for _, c := range chains {
			for _, x := range withholding.Body.Chains {
				if x.Chain == string(c) {
					out = append(out, LandedJSON{Chain: x.Chain, Block: hx(x.Block), Landed: landed})
				}
			}
		}
		return out
	}
	lost := view("no", Parent, Aux) // the reader's main chain holds another block at each height
	count := func(name string, evs []json.RawMessage, v []LandedJSON, tally map[string]any) {
		b.add("reports", name, ReportInput{Events: evs, Versions: keys, Against: hx(an[:]), ChainView: v}, tally)
	}
	tl := func(against, handedOn, unconfirmed, unverified, landed int) map[string]any {
		return map[string]any{"against": against, "handed_on": handedOn, "unconfirmed": unconfirmed, "unverified": unverified, "landed": landed}
	}
	one1 := func(c string) map[types.ChainID]string { return one(Parent, c) }
	count("one block, resubmitted: two receipts (another received_at), counted once per block", []json.RawMessage{
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil),
		reportEventOf(pr(later, held5b), one1(snp07.ClaimWithheld), Client, nil),
		reportEventOf(pr(later, held5b), both(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(2, 0, 0, 0, 0))
	count("one receipt re-published under three keys: counted once per accused block", []json.RawMessage{
		reportEventOf(pr(withholding, held5), both(snp07.ClaimWithheld), Client, nil),
		reportEventOf(pr(withholding, held5), both(snp07.ClaimWithheld), Miner, nil),
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimLate), OtherKey, nil),
		reportEvent(refused, blk.Header[:], auxH, both(snp07.ClaimWithheld), Miner, nil),
	}, lost, tl(2, 0, 0, 0, 0))
	count("withheld over an accepted, delivered answer (a block lost in a race reads the same): handed on, never counted (P3F4-3)", []json.RawMessage{
		reportEvent(honest, blk.Header[:], auxH, both(snp07.ClaimWithheld), Client, nil),
		reportEvent(honest, blk.Header[:], auxH, both(snp07.ClaimWithheld), Miner, nil),
	}, lost, tl(0, 2, 0, 0, 0))
	count("withheld over a pending answer the NSP said it delivered: handed on, never counted", []json.RawMessage{
		reportEvent(pendingSent, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 1, 0, 0, 0))
	count("an engineered orphan (accepted at tip + 1, the rival block pushed first) reported withheld, then the same block withheld over a pending, undelivered receipt and its later one: one accusation, nothing left handed on", []json.RawMessage{
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
		reportEventOf(pr(later, held5b), one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(1, 0, 0, 0, 0))
	// late follows withheld (P3F5-2, P3R5-ATT-01): the engineered orphan by one changed word.
	count("late over an accepted, delivered answer (the engineered orphan, P3R5-ATT-01): handed on, never counted", []json.RawMessage{
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimLate), Client, nil),
	}, lost, tl(0, 1, 0, 0, 0))
	count("late over a pending answer the NSP said it delivered: handed on, never counted", []json.RawMessage{
		reportEvent(pendingSent, blk.Header[:], auxH, one1(snp07.ClaimLate), Client, nil),
	}, lost, tl(0, 1, 0, 0, 0))
	count("withheld over an accepted answer, then late on the same block over the same answer: 0 accusations", []json.RawMessage{
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimLate), Miner, nil),
	}, lost, tl(0, 1, 0, 0, 0))
	count("late over a pending, undelivered answer still pending 5 s on, the block out of the main chain: an accusation", []json.RawMessage{
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimLate), Client, nil),
	}, lost, tl(1, 0, 0, 0, 0))
	// Two receipts 5 s apart and the reader's chain view (P3F5-3, P3R5-AUD-01, ATT-03).
	count("withheld over one pending, undelivered receipt (a node slower than 2 s answers the same): unconfirmed, never counted", []json.RawMessage{
		reportEvent(withholding, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 0, 1, 0, 0))
	count("withheld with a later receipt that says delivered (the honest slow NSP): unconfirmed, never counted", []json.RawMessage{
		reportEventOf(pr(withholding, heldAt(snp07.LaterReceiptGap, func(c *snp07v1.ChainResult) { c.Delivered = true })), one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 0, 1, 0, 0))
	count("withheld with a later receipt that says accepted: unconfirmed, never counted", []json.RawMessage{
		reportEventOf(pr(withholding, heldAt(snp07.LaterReceiptGap, func(c *snp07v1.ChainResult) { c.State, c.Delivered = snp07v1.State_STATE_ACCEPTED, true })), one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 0, 1, 0, 0))
	count("withheld with a later receipt still pending but reason untracked: unconfirmed", []json.RawMessage{
		reportEventOf(pr(withholding, heldAt(snp07.LaterReceiptGap, func(c *snp07v1.ChainResult) { c.Reason = snp07.ReasonUntracked })), one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 0, 1, 0, 0))
	count("withheld with both receipts pending, the reader's chain view unknown: unverified, never counted", []json.RawMessage{
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil),
	}, nil, tl(0, 0, 0, 1, 0))
	count("withheld with both receipts pending, the block in the reader's main chain (it landed): landed, never counted", []json.RawMessage{
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil),
	}, view("yes", Parent), tl(0, 0, 0, 0, 1))
	// Judge is pure (P3F6-3, P3R6-COR-04/ATT-03): a reader whose view changes judges the same reports again, so an
	// accusation is taken back when a reorg lands the block, and an unverified block becomes what the new view says.
	accused := []json.RawMessage{
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil),
		reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Miner, nil),
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimWithheld), OtherKey, nil),
	}
	count("re-judged: an accused block, both receipts pending, the view says lost: one accusation", accused, lost, tl(1, 0, 0, 0, 0))
	count("re-judged: the same reports after a reorg puts the block in the main chain: landed, the accusation taken back", accused, view("yes", Parent), tl(0, 0, 0, 0, 1))
	count("re-judged: the same reports while the view cannot tell: unverified, not counted", accused, nil, tl(0, 0, 0, 1, 0))
	count("re-judged: the same reports in reverse order, the view says lost: one accusation (order-free)",
		[]json.RawMessage{accused[2], accused[1], accused[0]}, lost, tl(1, 0, 0, 0, 0))
	count("one block, handed on in two receipts (accepted; pending, said delivered): the lower receipt digest's text is shown", []json.RawMessage{
		reportEvent(pendingSent, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
		reportEvent(honest, blk.Header[:], auxH, one1(snp07.ClaimWithheld), Client, nil),
	}, lost, tl(0, 1, 0, 0, 0))
	count("a false-refusal counts whatever the chain view (its evidence is the re-run)", []json.RawMessage{
		reportEventOf(withSub(refused, ct, good, blk.Header, auxH), one1(snp07.ClaimFalseRefusal), Client, nil),
	}, view("yes", Parent), tl(1, 0, 0, 0, 0))
	// The later receipt's own validity: the same submission, received at least 5 s on, a valid receipt.
	laterBad := func(name string, l *snp07v1.SubmitReceipt) {
		add("withheld with a later receipt "+name+": not valid", reportEventOf(pr(withholding, l), one1(snp07.ClaimWithheld), Client, nil), keys, false,
			map[string]any{"why": "report", "claim_backed": true})
	}
	laterBad("received 4 999 ms after the first", heldAt(snp07.LaterReceiptGap-1, nil))
	laterBad("received before the first", resign(func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt -= snp07.LaterReceiptGap
		b.Chains[0].State, b.Chains[0].Delivered = snp07v1.State_STATE_PENDING, false
	}))
	laterBad("for another submission (submission_digest)", resign(func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt += snp07.LaterReceiptGap
		b.SubmissionDigest = bytes.Repeat([]byte{7}, 32)
		b.Chains[0].State, b.Chains[0].Delivered = snp07v1.State_STATE_PENDING, false
	}))
	laterBad("under another group", resign(func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt += snp07.LaterReceiptGap
		b.Group = "scrypt-other"
	}))
	ck := XOnly(OtherKey)
	laterBad("from another submitter", resign(func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt += snp07.LaterReceiptGap
		b.Submitter = ck[:]
	}))
	// The later receipt is the same server's: the same receipt_pubkey, the called endpoint's key, which the client
	// checked on both receipts (P3F7-7, P3R7-AUD-01). instance_id is opaque and the server's to write, so it is not
	// matched: a withholding server that writes a new one in each answer is still accused.
	newInstance := resign(func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt += snp07.LaterReceiptGap
		b.InstanceId = "nsp1-b"
		b.Chains[0].State, b.Chains[0].Delivered = snp07v1.State_STATE_PENDING, false
	})
	b.add("reports", "withheld with a later receipt under another instance_id, the same receipt_pubkey, 5 s on, still pending, the view says lost: valid, an accusation (P3F7-7)", ReportInput{
		Event: reportEventOf(pr(withholding, newInstance), one1(snp07.ClaimWithheld), Client, nil), Versions: keys, ChainView: lost},
		map[string]any{"valid": true, "claims": []any{map[string]any{"chain": string(Parent), "still_held": true, "standing": "accusation", "text": snp07.TextWithheld}}})
	twoKeys := []AnnouncedJSON{version(&an, Service, Version1, 1_799_999_000, XOnly(ReceiptKey), ck)}
	otherServer, _ := snp07.SignReceipt(func() *snp07v1.ReceiptBody {
		b := proto.Clone(held5.Body).(*snp07v1.ReceiptBody)
		b.ReceiptPubkey = ck[:]
		return b
	}(), OtherKey)
	add("withheld with a later receipt signed by another endpoint's key of the same version (another receipt_pubkey), still pending: not valid",
		reportEventOf(pr(withholding, otherServer), one1(snp07.ClaimWithheld), Client, nil), twoKeys, false, map[string]any{"why": "report", "claim_backed": true})
	forged := proto.Clone(held5).(*snp07v1.SubmitReceipt)
	forged.Sig = bytes.Clone(withholding.Sig)
	add("withheld with a later receipt whose signature does not verify: not valid", reportEventOf(pr(withholding, forged), one1(snp07.ClaimWithheld), Client, nil), keys, false,
		map[string]any{"why": "receipt-sig"})
	unlistedLater, _ := snp07.SignReceipt(func() *snp07v1.ReceiptBody {
		b := proto.Clone(held5.Body).(*snp07v1.ReceiptBody)
		b.ReceiptPubkey = ck[:]
		return b
	}(), OtherKey)
	add("withheld with a later receipt signed by a key no version lists: not valid (another receipt_pubkey: not the same server's, a cheap check before any key)", reportEventOf(pr(withholding, unlistedLater), one1(snp07.ClaimWithheld), Client, nil), keys, false,
		map[string]any{"why": "report"})
	add("withheld with a later receipt under an unknown tag: unknown-version", reportEventOf(pr(withholding, func() *snp07v1.SubmitReceipt {
		r := proto.Clone(held5).(*snp07v1.SubmitReceipt)
		r.Tag = "snp07-receipt-v9"
		return r
	}()), one1(snp07.ClaimWithheld), Client, nil), keys, false, map[string]any{"why": "receipt-version", "unknown_version": true})
	add("withheld with a later receipt carrying a lowerCamel key: not valid (signed bytes)", reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, func(e *nip01.Event) {
		if strings.Count(e.Content, `"later_receipt":{"body":{`) != 1 {
			panic("report content: later_receipt")
		}
		e.Content = strings.Replace(e.Content, `"later_receipt":{"body":{`, `"later_receipt":{"body":{"journalSeq":"1",`, 1)
	}), keys, false, map[string]any{"why": "report"})
	add("withheld with both receipts pending, one report: valid, the claim still held", reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil), keys, true,
		map[string]any{"claims": []any{map[string]any{"chain": string(Parent), "claim": "withheld", "still_held": true, "standing": "unverified"}}})
	b.add("reports", "withheld with both receipts pending, the reader's view says lost: valid, an accusation", ReportInput{
		Event: reportEventOf(pr(withholding, held5), one1(snp07.ClaimWithheld), Client, nil), Versions: keys, ChainView: lost},
		map[string]any{"valid": true, "claims": []any{map[string]any{"chain": string(Parent), "still_held": true, "standing": "accusation"}}})
}
