package snp07

import (
	"fmt"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/pjson"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The list bounds of a block report's content (SNP-07 §Block report, P3F4-8).
const (
	MaxReportChains = 255 // aux headers, and the receipt's chains
	MaxReportBranch = 30  // hashes in any branch of the template: a CheckedTemplate's own bound (P3R6-COR-06)
)

var reportLimits = func() pjson.Limits {
	rep := (&snp07v1.BlockReport{}).ProtoReflect().Descriptor()
	body := (&snp07v1.ReceiptBody{}).ProtoReflect().Descriptor()
	ct := (&snp07v1.CheckedTemplate{}).ProtoReflect().Descriptor()
	ac := (&snp07v1.AuxCommit{}).ProtoReflect().Descriptor()
	name := func(md protoreflect.MessageDescriptor, f string) protoreflect.FullName {
		return md.Fields().ByName(protoreflect.Name(f)).FullName()
	}
	return pjson.Limits{
		name(rep, "aux"): MaxReportChains, name(body, "chains"): MaxReportChains, name(ct, "aux"): MaxAuxEntries,
		name(ct, "coinbase_branch"): MaxReportBranch, name(ct, "aux_branch"): MaxReportBranch,
		name(ac, "coinbase_branch"): MaxReportBranch,
	}
}()

// DecodeReportContent reads a block report's content (SNP-07 §Block report) the one way every SDK reads it: SNP-01
// §Reading JSON (strict JSON, each key once and compared exactly, nesting at most 64, every number an integer
// literal) and SNP-03 §Encoding's protojson form (proto field names only, integers canonical, bytes canonical standard
// base64, enums by name only). A key or enum value the BlockReport descriptor lacks is ignored — in template too,
// where it is dropped before the template digest (P3R3-EXT-03) — except inside
// receipt and later_receipt, whose subtrees are signed: a receipt whose tag this reader does not know is
// ErrReceiptVersion (a newer version: its fields are not this reader's to judge); under a known tag an unknown inside
// either (a lowerCamel spelling of a receipt field included) makes the content invalid, so no unsigned value rides
// beside a valid signature.
//
// The lists are bounded as cheap checks, before any entry is read (P3F4-8): aux and receipt.body.chains at most
// MaxReportChains entries (later_receipt's too), template.aux at most MaxAuxEntries, every branch at most MaxReportBranch hashes.
func DecodeReportContent(content string) (*snp07v1.BlockReport, error) {
	var rep snp07v1.BlockReport
	var inReceipt string
	err := pjson.Decode([]byte(content), &rep, func(path string) error {
		if inReceipt == "" && signedPath(path) {
			inReceipt = path
		}
		return nil
	}, reportLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: content: %w", ErrReport, err)
	}
	for _, r := range []*snp07v1.SubmitReceipt{rep.GetReceipt(), rep.GetLaterReceipt()} {
		if t := r.GetTag(); t != "" && t != ReceiptTag {
			return nil, fmt.Errorf("%w: %w", ErrReport, ErrReceiptVersion)
		}
	}
	if inReceipt != "" {
		return nil, fmt.Errorf("%w: content: %s is not a field of the signed receipt", ErrReport, inReceipt)
	}
	return &rep, nil
}

// signedPath reports whether a content path lies inside a signed receipt (receipt or later_receipt).
func signedPath(path string) bool {
	for _, p := range []string{"receipt", "later_receipt"} {
		if strings.HasPrefix(path, p+".") || strings.HasPrefix(path, p+"[") {
			return true
		}
	}
	return false
}
