package types

import (
	"strings"
	"testing"
	"unicode"

	"github.com/soprinter/go-sharenote/v3/types/typesv1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// TestEnumNaming checks D-a rule 2 on the proto: every enum's value 0 is <ENUM>_UNSPECIFIED and every value carries
// the enum's prefix.
func TestEnumNaming(t *testing.T) {
	fd := typesv1.File_sharenote_types_v1_types_proto
	if fd.Package() != "sharenote.types.v1" || fd.Path() != "sharenote/types/v1/types.proto" {
		t.Fatal(fd.Package(), fd.Path())
	}
	enums := fd.Enums()
	if enums.Len() == 0 {
		t.Fatal("no enums")
	}
	for i := 0; i < enums.Len(); i++ {
		e := enums.Get(i)
		prefix := upperSnake(string(e.Name())) + "_"
		vals := e.Values()
		if v0 := vals.ByNumber(0); v0 == nil || string(v0.Name()) != prefix+"UNSPECIFIED" {
			t.Errorf("%s: value 0 is not %sUNSPECIFIED", e.Name(), prefix)
		}
		for j := 0; j < vals.Len(); j++ {
			if !strings.HasPrefix(string(vals.Get(j).Name()), prefix) {
				t.Errorf("%s: %s lacks %s", e.Name(), vals.Get(j).Name(), prefix)
			}
		}
	}
}

func upperSnake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && unicode.IsUpper(r) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

func TestChainProto(t *testing.T) {
	opts := protojson.MarshalOptions{UseProtoNames: true}
	for _, c := range Default().Chains() {
		m := c.Proto()
		b, err := opts.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var back typesv1.Chain
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, &back); err != nil || !proto.Equal(&back, m) {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if m.Id != string(c.ID) || m.Decimals != uint32(c.Decimals) || (m.AuxChainId != nil) != c.HasAuxChainID ||
			len(m.Subsidy) != len(c.SubsidyEras) {
			t.Fatal(c.ID)
		}
	}
	f, _ := Default().Lookup(Flokicoin)
	b, _ := opts.Marshal(f.Proto())
	for _, want := range []string{`"aux_chain_id":33`, `"merge_scheme":"MERGE_SCHEME_AUXPOW"`, `"roles":["ROLE_PARENT","ROLE_AUX"]`,
		`"chain_id_mask":4128768`, `"segwit_hrp":"fc"`, `"floor_sat":"2100000000"`} {
		if !strings.Contains(strings.ReplaceAll(string(b), " ", ""), want) {
			t.Errorf("flokicoin JSON lacks %s: %s", want, b)
		}
	}
	z, _ := Default().Lookup(ZChain)
	if zm := z.Proto(); zm.Addresses != nil || zm.GetAuxChainId() != 0x534E || zm.Network != NetworkAny || zm.HeaderFormat != HeaderFormatBitcoin80 {
		t.Fatal(zm)
	}
	// P3R1-EXT-15: the record carries the P2SH versions, so a registry read from records names a P2SH refusal.
	if dm := func() *typesv1.Chain { d, _ := Default().Lookup(Dogecoin); return d.Proto() }(); len(dm.Addresses.P2ShVersions) == 0 ||
		dm.HeaderFormat != HeaderFormatBitcoin80 {
		t.Fatal(dm)
	}
	d, _ := Default().Lookup(Dogecoin)
	d.ForkBlock = &BlockRef{7, strings.Repeat("ab", 32)}
	if dm := d.Proto(); dm.ForkBlock.GetHeight() != 7 || dm.Subsidy[0].GetUnmodelled() == nil || dm.Subsidy[2].GetFixedSat() != 10_000*coin {
		t.Fatal(dm)
	}
	// D-a rule 4: a reader ignores an unknown field in protojson.
	var amt typesv1.Amount
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(`{"unit":"UNIT_CHAIN_SAT","chain":"dogecoin","value":"5","later":1}`), &amt); err != nil {
		t.Fatal(err)
	}
	if a, err := ParseAmount(&amt); err != nil || a.String() != "5 sat of dogecoin" {
		t.Fatal(a, err)
	}
	var _ protoreflect.Enum = UnitChainSat
}
