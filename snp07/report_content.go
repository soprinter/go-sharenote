package snp07

import (
	"fmt"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/pjson"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// DecodeReportContent reads a block report's content (SNP-07 §Block report) the one way every SDK reads it: SNP-01
// §Reading JSON (strict JSON, each key once and compared exactly, nesting at most 64, every number an integer
// literal) and SNP-03 §Encoding's protojson form (proto field names only, integers canonical, bytes canonical standard
// base64, enums by name only). A key or enum value the BlockReport descriptor lacks is ignored — in template too,
// where it is dropped before the template digest (P3R3-EXT-03) — except inside
// receipt, whose subtree is signed: a receipt whose tag this reader does not know is ErrReceiptVersion (a newer
// version: its fields are not this reader's to judge); under a known tag an unknown inside the receipt (a lowerCamel
// spelling of a receipt field included) makes the content invalid, so no unsigned value rides beside a valid signature.
func DecodeReportContent(content string) (*snp07v1.BlockReport, error) {
	var rep snp07v1.BlockReport
	var inReceipt string
	err := pjson.Decode([]byte(content), &rep, func(path string) error {
		if inReceipt == "" && (strings.HasPrefix(path, "receipt.") || strings.HasPrefix(path, "receipt[")) {
			inReceipt = path
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: content: %w", ErrReport, err)
	}
	if t := rep.GetReceipt().GetTag(); t != "" && t != ReceiptTag {
		return nil, fmt.Errorf("%w: %w", ErrReport, ErrReceiptVersion)
	}
	if inReceipt != "" {
		return nil, fmt.Errorf("%w: content: %s is not a field of the signed receipt", ErrReport, inReceipt)
	}
	return &rep, nil
}
