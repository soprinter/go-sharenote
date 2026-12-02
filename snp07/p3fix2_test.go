package snp07

import (
	"errors"
	"slices"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// P3 R2 EXT-02 (attack): a signed WorkRequest.features element holding a comma, padding or a repeat never grants a
// feature the grammar does not name, and past 32 elements nothing more is read.
func TestParseFeatureList(t *testing.T) {
	if got := ParseFeatureList([]string{"snp07.a,snp07.b", " snp07.c", "snp07.d", "snp07.d"}); !slices.Equal(got, []string{"snp07.d"}) {
		t.Fatal(got)
	}
	var many []string
	for range 40 {
		many = append(many, "x")
	}
	many = append(many, "snp07.late")
	if got := ParseFeatureList(many); len(got) != 0 {
		t.Fatal("an element past the 32nd was read", got)
	}
	if got := ParseFeatureList(nil); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}

// P3 R2 EXT-02 (attack): an NSP cannot switch on a feature the client did not request, nor change the stream's
// features after its first Full.
func TestStreamFeatures(t *testing.T) {
	s := Stream{Requested: []string{"snp07.client-tree"}}
	if err := s.checkFeatures(true, []string{"snp07.client-tree"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		first bool
		list  []string
	}{{true, []string{"snp07.other"}}, {true, []string{"snp07.client-tree", "snp07.client-tree"}}, {true, []string{"SNP07.client-tree"}},
		{false, []string{"snp07.client-tree"}}} {
		if err := s.checkFeatures(c.first, c.list); !errors.Is(err, ErrFeatures) || !Reopens(err) {
			t.Fatal(c, err)
		}
	}
	var v1 Stream
	if err := v1.checkFeatures(true, []string{"snp07.client-tree"}); !errors.Is(err, ErrFeatures) {
		t.Fatal("a v1 client given a feature", err)
	}
	if len(v1.Features()) != 0 {
		t.Fatal(v1.Features())
	}
}

// P3 R2 EXT-01: a receipt under an encoding tag the reader does not know is unknown-version on the binary path too,
// checked before anything else; "" and the v1 tag are the same encoding.
func TestReceiptTag(t *testing.T) {
	for _, tag := range []string{"snp07-receipt-v2", "SNP07-RECEIPT-V1", " snp07-receipt-v1"} {
		if err := VerifyReceipt(&snp07v1.SubmitReceipt{Tag: tag}, nil); !errors.Is(err, ErrReceiptVersion) {
			t.Fatal(tag, err)
		}
	}
	for _, tag := range []string{"", ReceiptTag} {
		if err := VerifyReceipt(&snp07v1.SubmitReceipt{Tag: tag}, nil); errors.Is(err, ErrReceiptVersion) {
			t.Fatal(tag, err)
		}
	}
}

// FuzzDecodeReportContent: never panics; content it takes carries no receipt field outside the descriptor.
func FuzzDecodeReportContent(f *testing.F) {
	f.Add(`{"receipt":{"body":{"received_at":"1","chains":[{"chain":"c","tip_height":"0"}]},"sig":"AAE="},"parent":{"chain":"c"}}`)
	f.Add(`{"receipt":{"body":{"receivedAt":"1"},"tag":"snp07-receipt-v9"}}`)
	f.Add(`{"note":[[[]]],"receipt":{"sig":" AAE="}}`)
	f.Fuzz(func(t *testing.T, s string) {
		rep, err := DecodeReportContent(s)
		if err == nil && rep == nil {
			t.Fatal("nil report without an error")
		}
		if err == nil && len(rep.GetReceipt().ProtoReflect().GetUnknown()) != 0 {
			t.Fatal("unknown bytes in a decoded receipt")
		}
	})
}
