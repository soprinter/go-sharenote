package snp07

import (
	"math"
	"unicode/utf8"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The list bounds of a submission (SNP-07 §Blocks step 1, P3F5-6), counted on the wire before any message is built:
// the bounds a CheckedTemplate already has, so a submission past them can never match its template.
const (
	MaxSubmissionAux    = 255 // BlockSubmission.aux entries
	MaxSubmissionBranch = 30  // hashes in BlockSubmission.coinbase_branch and in each AuxCommit.coinbase_branch
)

// maxWireDepth bounds the nesting the wire pass follows: a BlockSubmission holds AuxCommits, which hold nothing.
const maxWireDepth = 4

var (
	submissionDesc  = (&snp07v1.BlockSubmission{}).ProtoReflect().Descriptor()
	subBranchField  = submissionDesc.Fields().ByName("coinbase_branch")
	subAuxField     = submissionDesc.Fields().ByName("aux")
	auxBranchField  = (&snp07v1.AuxCommit{}).ProtoReflect().Descriptor().Fields().ByName("coinbase_branch")
	errWireNotFound = subBranchField == nil || subAuxField == nil || auxBranchField == nil
)

func wireCap(fd protoreflect.FieldDescriptor) int {
	switch fd {
	case subAuxField:
		return MaxSubmissionAux
	case subBranchField, auxBranchField:
		return MaxSubmissionBranch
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
	return !errWireNotFound && canonicalWire(raw, submissionDesc, 0)
}

// canonicalWire checks b as the canonical protobuf of a message of md. It supports the field kinds BlockSubmission
// and AuxCommit use (bytes, string, message, uint32, uint64, int32, enum, bool), singular or repeated (bytes and
// messages); any other kind — and a group, a fixed-width value or a packed list — is no canonical submission.
func canonicalWire(b []byte, md protoreflect.MessageDescriptor, depth int) bool {
	if depth > maxWireDepth {
		return false
	}
	var prev protowire.Number
	count := 0
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || n != protowire.SizeTag(num) {
			return false
		}
		fd := md.Fields().ByNumber(num)
		if fd == nil || num < prev {
			return false
		}
		if num == prev {
			if !fd.IsList() {
				return false
			}
			count++
		} else {
			prev, count = num, 1
		}
		if c := wireCap(fd); c > 0 && count > c {
			return false
		}
		b = b[n:]
		switch fd.Kind() {
		case protoreflect.BytesKind, protoreflect.StringKind, protoreflect.MessageKind:
			if typ != protowire.BytesType || fd.IsMap() {
				return false
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 || m != protowire.SizeBytes(len(v)) {
				return false
			}
			switch {
			case fd.Kind() == protoreflect.MessageKind:
				if !canonicalWire(v, fd.Message(), depth+1) {
					return false
				}
			case !fd.IsList() && len(v) == 0: // a default written
				return false
			case fd.Kind() == protoreflect.StringKind && !utf8.Valid(v):
				return false
			}
			b = b[m:]
		case protoreflect.Uint64Kind, protoreflect.Uint32Kind, protoreflect.Int32Kind, protoreflect.EnumKind, protoreflect.BoolKind:
			if typ != protowire.VarintType || fd.IsList() {
				return false
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 || m != protowire.SizeVarint(v) || v == 0 {
				return false
			}
			k, x := fd.Kind(), int64(v)
			if k == protoreflect.Uint32Kind && v > math.MaxUint32 ||
				(k == protoreflect.Int32Kind || k == protoreflect.EnumKind) && (x < math.MinInt32 || x > math.MaxInt32) ||
				k == protoreflect.BoolKind && v != 1 {
				return false // a value the decoder reads as another, which re-encodes differently
			}
			b = b[m:]
		default:
			return false
		}
	}
	return true
}
