package snp07

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// Size bounds of a template (SNP-07 §Templates, client check 1).
const (
	MinExtranonce = 4
	MaxExtranonce = 16
	MaxTemplateID = 128
	MaxToken      = 64
	// MaxTimeRoll is how far past the template's time a header's time may roll, in seconds.
	MaxTimeRoll = 600
	// MaxAuxTreeHeight is the highest aux tree a template may carry: tree_size ≤ 2^8.
	MaxAuxTreeHeight = snp02.MaxAuxHeight
	// MaxAuxEntries bounds a Full's aux entries, a delta's upsert + removed and a stream's chains: the 2^8 slots of
	// the largest tree less the z-chain's.
	MaxAuxEntries = 1<<MaxAuxTreeHeight - 1
	// MaxOmitted bounds a template's omitted list, MaxFeatures its features.
	MaxOmitted  = MaxAuxEntries
	MaxFeatures = 32
	// MaxTemplateMessage is the largest Template message a client takes, in bytes: its gRPC receive limit
	// (ClientCallOptions), so no message past it is ever decoded.
	MaxTemplateMessage = 1 << 20
)

// AuxTree is a template's aux tree: its size, merkle nonce, the z-chain's slot and the z-chain leaf's siblings.
type AuxTree struct {
	TreeSize    uint32
	MerkleNonce uint32
	Slot        uint32
	AuxBranch   snp02.Branch
}

// AuxCommit is one aux chain's block in a template: its header, its coinbase in full and the branch from that
// coinbase to the header's merkle root, at its slot in the aux tree.
type AuxCommit struct {
	Chain          types.ChainID
	Scheme         types.MergeScheme
	Slot           uint32
	Height         uint64
	Header         snp02.Header
	Coinbase       []byte
	CoinbaseBranch snp02.Branch
	Handle         []byte
}

// Equal reports whether a and b are the same AuxCommit, field for field.
func (a *AuxCommit) Equal(b *AuxCommit) bool {
	return a.Chain == b.Chain && a.Scheme == b.Scheme && a.Slot == b.Slot && a.Height == b.Height &&
		a.Header == b.Header && bytes.Equal(a.Coinbase, b.Coinbase) &&
		bytes.Equal(a.CoinbaseBranch, b.CoinbaseBranch) && bytes.Equal(a.Handle, b.Handle)
}

// Omitted is a chain the template leaves out, with why.
type Omitted struct {
	Chain  types.ChainID
	Code   string
	Reason string
	Since  uint64
}

// Omitted codes and reasons a v1 reader knows (SNP-07 §Templates). Any other is read as "mine on without that chain".
var (
	OmittedCodes   = []string{"degraded", "chain-withdrawn"}
	OmittedReasons = []string{"no-peers", "minority-fork", "tip-stale", "node-down", "self-check", "proposal-failed", "withdrawn"}
)

// Template is one template of a stream as a client mines it: a Full, or the template a delta or references
// produced, with every AuxCommit resolved (Stream.Apply). Its slices alias the messages it was decoded from.
type Template struct {
	ID             []byte
	Token          []byte
	Announcement   string
	Chain          types.ChainID // the parent
	Handle         []byte
	Height         uint64
	Version        int32
	PrevBlock      [32]byte // raw byte order
	Time           uint32
	Bits           uint32
	VersionMask    uint32
	Clean          bool
	CoinbaseHead   []byte
	CoinbaseMiddle []byte
	CoinbaseTail   []byte
	ExtranonceSize int
	CoinbaseBranch snp02.Branch
	Tree           AuxTree
	Aux            []AuxCommit
	Omitted        []Omitted
	Features       []string
}

// AuxOf returns the template's AuxCommit for chain.
func (t *Template) AuxOf(chain types.ChainID) (*AuxCommit, bool) {
	for i := range t.Aux {
		if t.Aux[i].Chain == chain {
			return &t.Aux[i], true
		}
	}
	return nil, false
}

// Shape errors: a message that fails one does not decode (client check 1).
var (
	ErrID           = errors.New("snp07: template id longer than 128 bytes")
	ErrToken        = errors.New("snp07: template token not 1 to 64 bytes")
	ErrPrevBlock    = errors.New("snp07: prev_block is not 32 bytes")
	ErrBranchHash   = errors.New("snp07: a branch hash is not 32 bytes")
	ErrBranchLength = errors.New("snp07: a branch holds more than 30 hashes")
	ErrExtranonce   = errors.New("snp07: extranonce_size is not between 4 and 16")
	ErrAuxHeader    = errors.New("snp07: an aux header is not 80 bytes")
	ErrNoTree       = errors.New("snp07: the template has no aux tree")
	ErrChainName    = errors.New("snp07: a chain is not a ChainId")
	ErrAuxDuplicate = errors.New("snp07: a chain is listed twice in the template's aux entries")
	ErrTooMany      = errors.New("snp07: a template carries more aux entries, omitted chains or features than SNP-07 allows")
)

// Delivery errors (SNP-07 §Negotiation): the client discards the template and reopens the stream; more than 3 such
// reopens in 10 minutes make the endpoint a fault (ReopenBudget).
var (
	ErrUnknownCase  = errors.New("snp07: a Template.body or AuxEntry case this reader does not know")
	ErrUnknownBase  = errors.New("snp07: AuxDelta.base_id is not the template last written on the stream")
	ErrUnknownRef   = errors.New("snp07: AuxRef names a chain with no AuxCommit written on the stream")
	ErrFirstNotFull = errors.New("snp07: a stream's first template is not a Full with every AuxCommit in full")
	ErrDeltaChain   = errors.New("snp07: AuxDelta removes a chain the base template lacks, or upserts and removes one chain")
	ErrStreamChains = errors.New("snp07: a stream wrote AuxCommits for more than 255 chains")
	// ErrFeatures: Template.features on a Full that is not the stream's first, or naming a feature the request did
	// not list, outside the grammar, or twice — the client's and the NSP's views of the stream differ.
	ErrFeatures = errors.New("snp07: Template.features not a subset of the requested features on the stream's first Full")
)

// Reopens reports whether a delivery error asks the client to discard the template and reopen the stream.
func Reopens(err error) bool {
	return errors.Is(err, ErrUnknownCase) || errors.Is(err, ErrUnknownBase) || errors.Is(err, ErrUnknownRef) ||
		errors.Is(err, ErrFirstNotFull) || errors.Is(err, ErrDeltaChain) || errors.Is(err, ErrStreamChains) ||
		errors.Is(err, ErrFeatures) || errors.Is(err, ErrRepeat) || errors.Is(err, ErrHeartbeat)
}

func branch(hs [][]byte) (snp02.Branch, error) {
	if len(hs) > snp02.MaxBranch {
		return nil, ErrBranchLength
	}
	b := make(snp02.Branch, 0, 32*len(hs))
	for _, h := range hs {
		if len(h) != 32 {
			return nil, ErrBranchHash
		}
		b = append(b, h...)
	}
	return b, nil
}

func splitBranch(b snp02.Branch) [][]byte {
	if b.Len() == 0 {
		return nil
	}
	out := make([][]byte, b.Len())
	for i := range out {
		out[i] = b[32*i : 32*i+32 : 32*i+32]
	}
	return out
}

func chainID(s string) (types.ChainID, error) {
	if !types.ChainID(s).Valid() {
		return "", fmt.Errorf("%w: %q", ErrChainName, s)
	}
	return types.ChainID(s), nil
}

func decodeTree(m *snp07v1.AuxTree) (AuxTree, error) {
	if m == nil {
		return AuxTree{}, ErrNoTree
	}
	b, err := branch(m.GetAuxBranch())
	if err != nil {
		return AuxTree{}, err
	}
	return AuxTree{TreeSize: m.GetTreeSize(), MerkleNonce: m.GetMerkleNonce(), Slot: m.GetSlot(), AuxBranch: b}, nil
}

func (a *AuxTree) proto() *snp07v1.AuxTree {
	return &snp07v1.AuxTree{TreeSize: a.TreeSize, MerkleNonce: a.MerkleNonce, Slot: a.Slot, AuxBranch: splitBranch(a.AuxBranch)}
}

// DecodeAuxCommit decodes an AuxCommit, checking its shapes.
func DecodeAuxCommit(m *snp07v1.AuxCommit) (AuxCommit, error) {
	c, err := chainID(m.GetChain())
	if err != nil {
		return AuxCommit{}, err
	}
	if len(m.GetHeader()) != snp02.HeaderSize {
		return AuxCommit{}, ErrAuxHeader
	}
	b, err := branch(m.GetCoinbaseBranch())
	if err != nil {
		return AuxCommit{}, err
	}
	a := AuxCommit{Chain: c, Scheme: m.GetScheme(), Slot: m.GetSlot(), Height: m.GetHeight(),
		Coinbase: m.GetCoinbase(), CoinbaseBranch: b, Handle: m.GetHandle()}
	copy(a.Header[:], m.GetHeader())
	return a, nil
}

// Proto encodes a as a message.
func (a *AuxCommit) Proto() *snp07v1.AuxCommit {
	return &snp07v1.AuxCommit{Chain: string(a.Chain), Scheme: a.Scheme, Slot: a.Slot, Height: a.Height,
		Header: bytes.Clone(a.Header[:]), Coinbase: slices.Clip(a.Coinbase), CoinbaseBranch: splitBranch(a.CoinbaseBranch),
		Handle: slices.Clip(a.Handle)}
}

func decodeOmitted(ms []*snp07v1.Omitted) ([]Omitted, error) {
	out := make([]Omitted, 0, len(ms))
	for _, m := range ms {
		c, err := chainID(m.GetChain())
		if err != nil {
			return nil, err
		}
		out = append(out, Omitted{Chain: c, Code: m.GetCode(), Reason: m.GetReason(), Since: m.GetSince()})
	}
	return out, nil
}

func omittedProto(os []Omitted) []*snp07v1.Omitted {
	out := make([]*snp07v1.Omitted, len(os))
	for i, o := range os {
		out[i] = &snp07v1.Omitted{Chain: string(o.Chain), Code: o.Code, Reason: o.Reason, Since: o.Since}
	}
	return out
}

// decodeParent decodes a Full's parent fields into t (not its aux entries).
func decodeParent(t *Template, m *snp07v1.Full) error {
	c, err := chainID(m.GetChain())
	if err != nil {
		return err
	}
	if len(m.GetPrevBlock()) != 32 {
		return ErrPrevBlock
	}
	if n := m.GetExtranonceSize(); n < MinExtranonce || n > MaxExtranonce {
		return ErrExtranonce
	}
	if t.CoinbaseBranch, err = branch(m.GetCoinbaseBranch()); err != nil {
		return err
	}
	if t.Tree, err = decodeTree(m.GetTree()); err != nil {
		return err
	}
	if t.Omitted, err = decodeOmitted(m.GetOmitted()); err != nil {
		return err
	}
	t.Announcement, t.Chain, t.Handle, t.Height = m.GetAnnouncement(), c, m.GetHandle(), m.GetHeight()
	t.Version = int32(m.GetVersion())
	copy(t.PrevBlock[:], m.GetPrevBlock())
	t.Time, t.Bits, t.VersionMask, t.Clean = m.GetTime(), m.GetBits(), m.GetVersionMask(), m.GetClean()
	t.CoinbaseHead, t.CoinbaseMiddle, t.CoinbaseTail = m.GetCoinbaseHead(), m.GetCoinbaseMiddle(), m.GetCoinbaseTail()
	t.ExtranonceSize = int(m.GetExtranonceSize())
	t.Features = m.GetFeatures()
	return nil
}

func checkIDToken(m *snp07v1.Template) error {
	if len(m.GetId()) > MaxTemplateID {
		return ErrID
	}
	if n := len(m.GetToken()); n < 1 || n > MaxToken {
		return ErrToken
	}
	return nil
}

// Stream is a client's view of one WorkStream (SNP-07 §Templates, Delivery): the template last written on it and,
// per chain, the AuxCommit last written, which an AuxRef or an AuxDelta builds on. A delivery error (Reopens) asks
// the client to discard the template and reopen the stream with a new Stream. A shape error drops the template only.
type Stream struct {
	// Requested is the features the stream's WorkRequest listed, as ParseFeatureList reads them; nil for a v1
	// client. The first Full may name only these (Template.features), and only on it; the client applies Features.
	Requested []string
	last      *Template
	lastID    []byte // the id of the template message last written, decoded or not
	wrote     bool   // a template message was written on the stream
	aux       map[types.ChainID]AuxCommit
	features  []string
}

// Last returns the template last written on the stream, nil before the first or after one that did not decode.
func (s *Stream) Last() *Template { return s.last }

// Features returns the features in effect on the stream: those both the request and the stream's first Full name
// (SNP-07 §Negotiation); empty before the first Full and for a v1 stream.
func (s *Stream) Features() []string { return slices.Clone(s.features) }

// checkFeatures applies SNP-07 §Negotiation to Template.features: set only on the stream's first Full, each element
// a name of the grammar that the request listed, none twice.
func (s *Stream) checkFeatures(first bool, list []string) error {
	if len(list) == 0 {
		return nil
	}
	if !first {
		return fmt.Errorf("%w: features on a Full that is not the stream's first", ErrFeatures)
	}
	for i, f := range list {
		if !FeatureName(f) || !slices.Contains(s.Requested, f) || slices.Contains(list[:i], f) {
			return fmt.Errorf("%w: %q", ErrFeatures, f)
		}
	}
	return nil
}

// Apply decodes the next message of the stream into the template it carries, resolving references and deltas. The
// result still has to pass Check before it is mined.
//
// A heartbeat is no template: Apply answers ErrNotTemplate and leaves the stream as it was (Read reads it). A
// template with the id of the template last written is ErrRepeat (SNP-07 §Templates: every template is new work).
func (s *Stream) Apply(m *snp07v1.Template) (*Template, error) {
	if IsHeartbeat(m) {
		return nil, ErrNotTemplate
	}
	t, err := s.apply(m)
	if err != nil {
		s.last = nil
		return nil, err
	}
	s.last = t
	return t, nil
}

func (s *Stream) apply(m *snp07v1.Template) (*Template, error) {
	if err := checkIDToken(m); err != nil {
		return nil, err
	}
	if s.wrote && bytes.Equal(m.GetId(), s.lastID) {
		return nil, ErrRepeat
	}
	s.wrote = true
	s.lastID = append(s.lastID[:0], m.GetId()...) // reused: no allocation per template (SPEC1R1-PERF-01)
	switch b := m.GetBody().(type) {
	case *snp07v1.Template_Full:
		f := b.Full
		if len(f.GetAux()) > MaxAuxEntries || len(f.GetOmitted()) > MaxOmitted || len(f.GetFeatures()) > MaxFeatures {
			return nil, ErrTooMany
		}
		return s.full(m, f)
	case *snp07v1.Template_AuxDelta:
		d := b.AuxDelta
		if len(d.GetUpsert())+len(d.GetRemoved()) > MaxAuxEntries || len(d.GetOmitted()) > MaxOmitted {
			return nil, ErrTooMany
		}
		return s.delta(m, d)
	}
	return nil, ErrUnknownCase
}

// remember records the AuxCommits a message wrote, the stream holding at most MaxAuxEntries chains.
func (s *Stream) remember(written []AuxCommit) error {
	if s.aux == nil {
		s.aux = make(map[types.ChainID]AuxCommit, len(written))
	}
	n := len(s.aux)
	for i := range written {
		if _, ok := s.aux[written[i].Chain]; !ok {
			n++
		}
	}
	if n > MaxAuxEntries {
		return ErrStreamChains
	}
	for i := range written {
		s.aux[written[i].Chain] = written[i]
	}
	return nil
}

func (s *Stream) full(m *snp07v1.Template, f *snp07v1.Full) (*Template, error) {
	first := s.aux == nil
	if err := s.checkFeatures(first, f.GetFeatures()); err != nil {
		return nil, err
	}
	t := &Template{ID: m.GetId(), Token: m.GetToken()}
	if err := decodeParent(t, f); err != nil {
		return nil, err
	}
	var written []AuxCommit
	seen := make(map[types.ChainID]struct{}, len(f.GetAux()))
	t.Aux = make([]AuxCommit, 0, len(f.GetAux()))
	for _, e := range f.GetAux() {
		var a AuxCommit
		switch x := e.GetEntry().(type) {
		case *snp07v1.AuxEntry_Commit:
			var err error
			if a, err = DecodeAuxCommit(x.Commit); err != nil {
				return nil, err
			}
			written = append(written, a)
		case *snp07v1.AuxEntry_Ref:
			if first {
				return nil, ErrFirstNotFull
			}
			var ok bool
			if a, ok = s.aux[types.ChainID(x.Ref.GetChain())]; !ok {
				return nil, fmt.Errorf("%w: %q", ErrUnknownRef, x.Ref.GetChain())
			}
		default:
			return nil, ErrUnknownCase
		}
		if _, dup := seen[a.Chain]; dup {
			return nil, fmt.Errorf("%w: %s", ErrAuxDuplicate, a.Chain)
		}
		seen[a.Chain] = struct{}{}
		t.Aux = append(t.Aux, a)
	}
	if err := s.remember(written); err != nil {
		return nil, err
	}
	if first {
		s.features = slices.Clone(t.Features)
	}
	return t, nil
}

func (s *Stream) delta(m *snp07v1.Template, d *snp07v1.AuxDelta) (*Template, error) {
	if s.aux == nil {
		return nil, ErrFirstNotFull
	}
	if s.last == nil || !bytes.Equal(d.GetBaseId(), s.last.ID) {
		return nil, ErrUnknownBase
	}
	t := *s.last
	t.ID, t.Token, t.Clean = m.GetId(), m.GetToken(), false
	var err error
	if t.Tree, err = decodeTree(d.GetTree()); err != nil {
		return nil, err
	}
	if t.Omitted, err = decodeOmitted(d.GetOmitted()); err != nil {
		return nil, err
	}
	base := s.last.Aux
	at := make(map[types.ChainID]int, len(base))
	for i := range base {
		at[base[i].Chain] = i
	}
	removed := make(map[types.ChainID]bool, len(d.GetRemoved()))
	for _, r := range d.GetRemoved() {
		c := types.ChainID(r)
		if _, ok := at[c]; !ok || removed[c] {
			return nil, fmt.Errorf("%w: %q", ErrDeltaChain, r)
		}
		removed[c] = true
	}
	upserted := make([]AuxCommit, 0, len(d.GetUpsert()))
	byChain := make(map[types.ChainID]int, len(d.GetUpsert()))
	for _, u := range d.GetUpsert() {
		a, err := DecodeAuxCommit(u)
		if err != nil {
			return nil, err
		}
		if removed[a.Chain] {
			return nil, fmt.Errorf("%w: %s", ErrDeltaChain, a.Chain)
		}
		if _, dup := byChain[a.Chain]; dup {
			return nil, fmt.Errorf("%w: %s", ErrAuxDuplicate, a.Chain)
		}
		byChain[a.Chain] = len(upserted)
		upserted = append(upserted, a)
	}
	// The base's chains in order, each replaced by its upsert or dropped when removed, then the new chains in the
	// delta's order: O(n) over maps, whatever the counts.
	aux := make([]AuxCommit, 0, len(base)-len(removed)+len(upserted))
	for i := range base {
		c := base[i].Chain
		switch j, up := byChain[c]; {
		case removed[c]:
		case up:
			aux = append(aux, upserted[j])
		default:
			aux = append(aux, base[i])
		}
	}
	for i := range upserted {
		if _, inBase := at[upserted[i].Chain]; !inBase {
			aux = append(aux, upserted[i])
		}
	}
	t.Aux = aux
	if err := s.remember(upserted); err != nil {
		return nil, err
	}
	return &t, nil
}

// Encoder writes a stream's templates on the NSP's side, as Delivery requires: the first message a Full with every
// AuxCommit in full, then an AuxCommit equal to the one last written for its chain as an AuxRef, and an aux-only
// change as an AuxDelta against the template last written.
type Encoder struct {
	last *Template
	aux  map[types.ChainID]AuxCommit
}

// ErrDeltaParent is returned by Encoder.Delta when the template differs from the last one outside its aux part.
var ErrDeltaParent = errors.New("snp07: a delta changes only aux commits, the tree and omitted chains")

// Full encodes t as a Full, with references for AuxCommits already written. The message shares t's byte and string
// slices (never copied: one template feeds every connection), each clipped to its length, so a caller appending to
// a field of its message gets its own array and never writes into t.
func (e *Encoder) Full(t *Template) *snp07v1.Template {
	f := &snp07v1.Full{
		Announcement: t.Announcement, Chain: string(t.Chain), Handle: slices.Clip(t.Handle), Height: t.Height,
		Version: uint32(t.Version), PrevBlock: bytes.Clone(t.PrevBlock[:]), Time: t.Time, Bits: t.Bits,
		VersionMask: t.VersionMask, Clean: t.Clean, CoinbaseHead: slices.Clip(t.CoinbaseHead),
		CoinbaseMiddle: slices.Clip(t.CoinbaseMiddle), CoinbaseTail: slices.Clip(t.CoinbaseTail),
		ExtranonceSize: uint32(t.ExtranonceSize), CoinbaseBranch: splitBranch(t.CoinbaseBranch), Tree: t.Tree.proto(),
		Omitted: omittedProto(t.Omitted), Features: slices.Clip(t.Features),
	}
	if e.aux == nil {
		e.aux = make(map[types.ChainID]AuxCommit)
		// a stream's first Full carries every AuxCommit in full
		for i := range t.Aux {
			f.Aux = append(f.Aux, &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Commit{Commit: t.Aux[i].Proto()}})
			e.aux[t.Aux[i].Chain] = t.Aux[i]
		}
	} else {
		for i := range t.Aux {
			a := &t.Aux[i]
			if w, ok := e.aux[a.Chain]; ok && w.Equal(a) {
				f.Aux = append(f.Aux, &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Ref{Ref: &snp07v1.AuxRef{Chain: string(a.Chain)}}})
				continue
			}
			f.Aux = append(f.Aux, &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Commit{Commit: a.Proto()}})
			e.aux[a.Chain] = *a
		}
	}
	e.last = t
	return &snp07v1.Template{Id: slices.Clip(t.ID), Token: slices.Clip(t.Token), Body: &snp07v1.Template_Full{Full: f}}
}

// Delta encodes t as an AuxDelta against the template last written; t must equal it outside Aux, Tree, Omitted,
// ID, Token and Clean (ErrDeltaParent otherwise, and before any Full).
func (e *Encoder) Delta(t *Template) (*snp07v1.Template, error) {
	if e.last == nil || !sameParent(e.last, t) {
		return nil, ErrDeltaParent
	}
	d := &snp07v1.AuxDelta{BaseId: slices.Clip(e.last.ID), Tree: t.Tree.proto(), Omitted: omittedProto(t.Omitted)}
	for i := range t.Aux {
		a := &t.Aux[i]
		if old, ok := e.last.AuxOf(a.Chain); ok && old.Equal(a) {
			continue
		}
		d.Upsert = append(d.Upsert, a.Proto())
		e.aux[a.Chain] = *a
	}
	for _, a := range e.last.Aux {
		if _, ok := t.AuxOf(a.Chain); !ok {
			d.Removed = append(d.Removed, string(a.Chain))
		}
	}
	e.last = t
	return &snp07v1.Template{Id: slices.Clip(t.ID), Token: slices.Clip(t.Token), Body: &snp07v1.Template_AuxDelta{AuxDelta: d}}, nil
}

func sameParent(a, b *Template) bool {
	return a.Announcement == b.Announcement && a.Chain == b.Chain && bytes.Equal(a.Handle, b.Handle) &&
		a.Height == b.Height && a.Version == b.Version && a.PrevBlock == b.PrevBlock && a.Time == b.Time &&
		a.Bits == b.Bits && a.VersionMask == b.VersionMask && bytes.Equal(a.CoinbaseHead, b.CoinbaseHead) &&
		bytes.Equal(a.CoinbaseMiddle, b.CoinbaseMiddle) && bytes.Equal(a.CoinbaseTail, b.CoinbaseTail) &&
		a.ExtranonceSize == b.ExtranonceSize && bytes.Equal(a.CoinbaseBranch, b.CoinbaseBranch) &&
		slices.Equal(a.Features, b.Features)
}

// ErrTimeRoll is returned for a header time outside the template's rolling range.
var ErrTimeRoll = errors.New("snp07: header time outside the template's rolling range (time to time + 600 s)")

// CheckTime checks that a header time lies in the template's rolling range, time to time + MaxTimeRoll.
func (t *Template) CheckTime(time uint32) error {
	if time < t.Time || uint64(time) > uint64(t.Time)+MaxTimeRoll {
		return ErrTimeRoll
	}
	return nil
}

// Coinbase assembles coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail. The extra-nonce
// must be exactly ExtranonceSize bytes.
func (t *Template) Coinbase(commitment [snp02.CommitmentSize]byte, extranonce []byte) ([]byte, error) {
	if len(extranonce) != t.ExtranonceSize {
		return nil, fmt.Errorf("snp07: extra-nonce is %d bytes, the template wants %d", len(extranonce), t.ExtranonceSize)
	}
	cb := make([]byte, 0, t.coinbaseLen())
	cb = append(cb, t.CoinbaseHead...)
	cb = append(cb, commitment[:]...)
	cb = append(cb, t.CoinbaseMiddle...)
	cb = append(cb, extranonce...)
	return append(cb, t.CoinbaseTail...), nil
}

func (t *Template) coinbaseLen() int {
	return len(t.CoinbaseHead) + snp02.CommitmentSize + len(t.CoinbaseMiddle) + t.ExtranonceSize + len(t.CoinbaseTail)
}

// commitAt and extraAt are where the commitment and the extra-nonce sit in the assembled coinbase.
func (t *Template) commitAt() int { return len(t.CoinbaseHead) }
func (t *Template) extraAt() int {
	return len(t.CoinbaseHead) + snp02.CommitmentSize + len(t.CoinbaseMiddle)
}

// reverse returns h byte-reversed: raw order to display order and back.
func reverse(h [32]byte) [32]byte {
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return h
}

// DisplayHex is a raw hash in display order hex (byte-reversed), as tags carry block hashes.
func DisplayHex(raw [32]byte) string {
	d := reverse(raw)
	return fmt.Sprintf("%x", d[:])
}
