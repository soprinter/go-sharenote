package snp07

import (
	"math"
	"unicode/utf8"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The list bounds of a submission (SNP-07 §Blocks step 1, P3F5-6), counted on the wire before any message is built:
// the bounds a CheckedTemplate already has, so a submission past them can never match its template.
const (
	MaxSubmissionAux    = 255 // BlockSubmission.aux entries
	MaxSubmissionBranch = 30  // hashes in BlockSubmission.coinbase_branch and in each AuxCommit.coinbase_branch
)

// The BlockSubmission field numbers step 2 reads on the wire (SNP-07 §Blocks; checked against the descriptor below).
const (
	subTemplateID   = 1
	subGroup        = 2
	subToken        = 3
	subAnnouncement = 4
	subAux          = 10
)

// maxWireDepth bounds the nesting the wire pass follows: a BlockSubmission holds AuxCommits, which hold nothing.
const maxWireDepth = 4

// wireKind is how the wire pass reads a field (the kinds BlockSubmission and AuxCommit use).
type wireKind uint8

const (
	wireNone    wireKind = iota // no such field, or a kind no canonical submission holds
	wireBytes                   // bytes
	wireString                  // string: valid UTF-8
	wireMessage                 // a nested message: canonical in turn
	wireUint64
	wireUint32
	wireInt32 // int32 and enums
	wireBool
)

// subField is one field of a wireTable: its kind, whether it repeats, its list bound (0: none) and, for a message,
// its own table.
type subField struct {
	kind wireKind
	list bool
	cap  int
	sub  *wireTable
}

// wireTable is a message's fields indexed by number, built once from its descriptor, so the pass makes no descriptor
// interface call per tag (P3R6-LAT-02).
type wireTable struct{ fields []subField }

func (t *wireTable) field(num protowire.Number) *subField {
	if num <= 0 || int(num) >= len(t.fields) || t.fields[num].kind == wireNone {
		return nil
	}
	return &t.fields[num]
}

func newWireTable(md protoreflect.MessageDescriptor, caps map[protoreflect.FullName]int, depth int) *wireTable {
	t := &wireTable{}
	fs := md.Fields()
	maxNum := 0
	for i := range fs.Len() {
		maxNum = max(maxNum, int(fs.Get(i).Number()))
	}
	t.fields = make([]subField, maxNum+1)
	for i := range fs.Len() {
		fd := fs.Get(i)
		f := subField{list: fd.IsList(), cap: caps[fd.FullName()]}
		switch fd.Kind() {
		case protoreflect.BytesKind:
			f.kind = wireBytes
		case protoreflect.StringKind:
			f.kind = wireString
		case protoreflect.MessageKind:
			if !fd.IsMap() && depth < maxWireDepth {
				f.kind, f.sub = wireMessage, newWireTable(fd.Message(), caps, depth+1)
			}
		case protoreflect.Uint64Kind:
			f.kind = wireUint64
		case protoreflect.Uint32Kind:
			f.kind = wireUint32
		case protoreflect.Int32Kind, protoreflect.EnumKind:
			f.kind = wireInt32
		case protoreflect.BoolKind:
			f.kind = wireBool
		default: // a kind no canonical submission holds: no field
		}
		t.fields[fd.Number()] = f
	}
	return t
}

var (
	submissionDesc  = (&snp07v1.BlockSubmission{}).ProtoReflect().Descriptor()
	subBranchField  = submissionDesc.Fields().ByName("coinbase_branch")
	subAuxField     = submissionDesc.Fields().ByName("aux")
	auxBranchField  = (&snp07v1.AuxCommit{}).ProtoReflect().Descriptor().Fields().ByName("coinbase_branch")
	errWireNotFound = subBranchField == nil || subAuxField == nil || auxBranchField == nil ||
		subAuxField.Number() != subAux || headField("template_id") != subTemplateID || headField("group") != subGroup ||
		headField("token") != subToken || headField("announcement") != subAnnouncement
	submissionTable = func() *wireTable {
		if errWireNotFound {
			return nil
		}
		return newWireTable(submissionDesc, map[protoreflect.FullName]int{subAuxField.FullName(): MaxSubmissionAux,
			subBranchField.FullName(): MaxSubmissionBranch, auxBranchField.FullName(): MaxSubmissionBranch}, 0)
	}()
)

func headField(name protoreflect.Name) protowire.Number {
	if fd := submissionDesc.Fields().ByName(name); fd != nil {
		return fd.Number()
	}
	return 0
}

// CanonicalSubmissionWire is step 1's form check on the bytes as received (SNP-07 §Blocks, P3F4-1, P3F5-6), in one
// pass over the wire that builds no message and allocates nothing: every field known, in number order and once (a
// repeated field's entries together), each tag, length and varint minimal, no default value written, every string
// valid UTF-8, each nested AuxCommit canonical in turn, and the list bounds (MaxSubmissionAux, MaxSubmissionBranch).
// It accepts exactly the bytes that are the canonical protobuf of the BlockSubmission they decode to
// (IsCanonicalSubmission, its oracle) and are within the bounds; it runs before proto.Unmarshal.
func CanonicalSubmissionWire(raw []byte) bool {
	_, ok := ReadSubmissionHead(raw)
	return ok
}

// SubmissionHead is what §Blocks step 2 reads of a submission, taken from the wire by the step-1 pass before any
// message is built (P3F6-5): the template id, group, token and announcement — slices of the bytes received, not
// copies (the caller must not modify them) — and how many AuxCommits it carries.
type SubmissionHead struct {
	TemplateID   []byte
	Group        []byte
	Token        []byte
	Announcement []byte
	Aux          int
}

// ReadSubmissionHead is step 1 (CanonicalSubmissionWire) returning the fields step 2 reads: ok only for the
// canonical bytes of a BlockSubmission within the list bounds. One pass, no allocation: an NSP runs step 2 on the
// head (Verifier.Admit, Template.Admits) and parses only a submission its step 2 admits, so keyless junk costs a scan
// and a template lookup, never a parse (SNP-07 §Blocks, P3R6-LAT-01).
func ReadSubmissionHead(raw []byte) (SubmissionHead, bool) {
	var h SubmissionHead
	if errWireNotFound || !canonicalWire(raw, submissionTable, &h) {
		return SubmissionHead{}, false
	}
	return h, true
}

// canonicalWire checks b as the canonical protobuf of a message of table t. It supports the field kinds
// BlockSubmission and AuxCommit use (bytes, string, message, uint32, uint64, int32, enum, bool), singular or repeated
// (bytes and messages); any other kind — and a group, a fixed-width value or a packed list — is no canonical
// submission. The nesting is bounded by the table (maxWireDepth).
//
// head, when set (the top level only), receives the fields step 2 reads.
func canonicalWire(b []byte, t *wireTable, head *SubmissionHead) bool {
	var prev protowire.Number
	count := 0
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || n != protowire.SizeTag(num) {
			return false
		}
		fd := t.field(num)
		if fd == nil || num < prev {
			return false
		}
		if num == prev {
			if !fd.list {
				return false
			}
			count++
		} else {
			prev, count = num, 1
		}
		if fd.cap > 0 && count > fd.cap {
			return false
		}
		b = b[n:]
		switch fd.kind {
		case wireBytes, wireString, wireMessage:
			if typ != protowire.BytesType {
				return false
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 || m != protowire.SizeBytes(len(v)) {
				return false
			}
			if head != nil {
				switch num {
				case subTemplateID:
					head.TemplateID = v
				case subGroup:
					head.Group = v
				case subToken:
					head.Token = v
				case subAnnouncement:
					head.Announcement = v
				case subAux:
					head.Aux = count
				default: // a field step 2 does not read
				}
			}
			switch {
			case fd.kind == wireMessage:
				if !canonicalWire(v, fd.sub, nil) {
					return false
				}
			case !fd.list && len(v) == 0: // a default written
				return false
			case fd.kind == wireString && !utf8.Valid(v):
				return false
			}
			b = b[m:]
		case wireUint64, wireUint32, wireInt32, wireBool:
			if typ != protowire.VarintType || fd.list {
				return false
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 || m != protowire.SizeVarint(v) || v == 0 {
				return false
			}
			x := int64(v)
			if fd.kind == wireUint32 && v > math.MaxUint32 || fd.kind == wireInt32 && (x < math.MinInt32 || x > math.MaxInt32) ||
				fd.kind == wireBool && v != 1 {
				return false // a value the decoder reads as another, which re-encodes differently
			}
			b = b[m:]
		default:
			return false
		}
	}
	return true
}
