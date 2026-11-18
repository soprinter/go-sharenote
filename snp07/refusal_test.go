package snp07_test

import (
	"fmt"
	"strings"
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
	got := snp07.ParseFeatures(" snp07.client-tree,bad, snp07.client-tree ,x.y,\tsnp03.a-1\t")
	if len(got) != 2 || got[0] != "snp07.client-tree" || got[1] != "snp03.a-1" {
		t.Fatal(got)
	}
	// The grammar (P3R1-EXT-07): ASCII only, case-sensitive, no trimming beyond space and tab, ≤ 32 names.
	for _, bad := range []string{"\ufeffsnp07.x", "snp07.x\u00a0", "SNP07.x", "snp07.X", "snp7.x", "snp07.-x", "snp07.1x",
		"snp07." + strings.Repeat("a", 33), "snp07.x y"} {
		if f := snp07.ParseFeatures(bad); f != nil {
			t.Errorf("%q read as %v", bad, f)
		}
	}
	if !snp07.FeatureName("snp07." + strings.Repeat("a", 32)) {
		t.Error("a 32-letter feature")
	}
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("snp07.f%d", i))
	}
	if n := len(snp07.ParseFeatures(strings.Join(many, ","))); n != snp07.MaxFeatures {
		t.Errorf("%d names kept, want %d", n, snp07.MaxFeatures)
	}
	if snp07.ParseFeatures("") != nil {
		t.Fatal("absent ⇒ the v1 set")
	}
	_ = snp07test.Group
}
