package snp07_test

import (
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// TestRefusalReceiptDetail: a refusal after the proof-of-work check carries its receipt as a status detail; a
// client reads both and reacts by its own class table.
func TestRefusalReceiptDetail(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	ref := snp07.NewRefusal(snp07.CodeCoinbaseMismatch, "coinbase differs")
	ref.Receipt = r
	st := ref.GRPCStatus()
	if st.Code() != codes.InvalidArgument {
		t.Fatal(st.Code())
	}
	back, err := snp07.ParseRefusal(st.Err())
	if err != nil || back.Code != snp07.CodeCoinbaseMismatch || back.Receipt == nil || !proto.Equal(back.Receipt, r) {
		t.Fatal(back, err)
	}
	if _, ok := back.Metadata["class"]; ok {
		t.Fatal("metadata.class read back")
	}
	if snp07.VerifyReceipt(back.Receipt, keys) != nil {
		t.Fatal("receipt detail does not verify")
	}
	if _, err := snp07.ParseRefusal(status.Error(codes.Internal, "x")); err == nil {
		t.Fatal("a plain status read as a refusal")
	}
	if _, err := snp07.ParseRefusal(nil); err == nil {
		t.Fatal("nil read as a refusal")
	}
}

func TestDowngradeAndFeatures(t *testing.T) {
	if snp07.Downgrade("a-later-code", nil) != snp07.CodeRefusedFault || snp07.Downgrade(snp07.CodeDraining, nil) != snp07.CodeDraining {
		t.Fatal("downgrade")
	}
	got := snp07.ParseFeatures(" snp07.client-tree,bad, snp07.client-tree ,x.y,")
	if len(got) != 2 || got[0] != "snp07.client-tree" || got[1] != "x.y" {
		t.Fatal(got)
	}
	if snp07.ParseFeatures("") != nil {
		t.Fatal("absent ⇒ the v1 set")
	}
	_ = snp07test.Group
}
