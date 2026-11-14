package snp01

import (
	"bytes"
	"errors"
	"testing"
)

func TestValidatedIdentity(t *testing.T) {
	if _, ok := ValidateIdentity([32]byte{}); ok {
		t.Fatal("validated the zero key")
	}
	v, ok := ValidateIdentity(gen)
	if !ok || v.Key() != gen {
		t.Fatal("refused the generator's x")
	}
	good := workedExample(t)
	r, _ := ParseRecord(good)
	got, err := v.AppendRecord(nil, &r)
	if err != nil || !bytes.Equal(got, good) {
		t.Fatalf("AppendRecord: %x %v", got, err)
	}
	var n, m Note
	if err := v.VerifyInto(&n, good); err != nil {
		t.Fatal(err)
	}
	if err := VerifyInto(&m, good); err != nil || n.H != m.H || !bytes.Equal(n.Raw, m.Raw) || n.Record.Identity != m.Record.Identity {
		t.Fatal("verdicts differ", err)
	}
	// Another identity, a zero value: the key check runs in full and refuses an invalid key.
	bad := raw(AlgSHA256D, [32]byte{}, 20, 0, nil, r.Nonce)
	other, _ := ValidateIdentity(gen)
	for name, w := range map[string]ValidatedIdentity{"validated another key": other, "zero value": {}} {
		if err := w.VerifyInto(&n, bad); !errors.Is(err, ErrIdentity) {
			t.Errorf("%s: %v", name, err)
		}
		br := r
		br.Identity = [32]byte{}
		if _, err := w.AppendRecord(nil, &br); !errors.Is(err, ErrEncode) {
			t.Errorf("%s: AppendRecord %v", name, err)
		}
	}
	// The other encoding checks still run for the validated identity.
	for _, mut := range []func(*Record){
		func(x *Record) { x.Algorithm = "SHA256D" },
		func(x *Record) { x.ZBit = ZBit{} },
		func(x *Record) { x.Binding = make([]byte, MaxField+1) },
	} {
		x := r
		mut(&x)
		if _, err := v.AppendRecord(nil, &x); !errors.Is(err, ErrEncode) {
			t.Errorf("AppendRecord accepted %+v", x.ZBit)
		}
	}
	if err := v.VerifyInto(&n, good[:len(good)-1]); err == nil {
		t.Fatal("verified a truncated record")
	}
}
