package snp01

// ValidatedIdentity is an identity that passed the BIP-340 key check (ValidIdentity) once. A minter holding one —
// snp07.Job does — encodes and verifies records of that identity without running the secp256k1 check again: a
// record whose identity equals the validated key skips it, any other identity is checked in full. The zero value
// validates nothing, so every identity is checked in full.
type ValidatedIdentity struct {
	key [32]byte
	ok  bool
}

// ValidateIdentity runs the key check on id once. It returns false for a key that is not a valid BIP-340 x-only key.
func ValidateIdentity(id [32]byte) (ValidatedIdentity, bool) {
	if !ValidIdentity(id[:]) {
		return ValidatedIdentity{}, false
	}
	return ValidatedIdentity{key: id, ok: true}, true
}

// Key returns the validated key (zero for the zero value).
func (v ValidatedIdentity) Key() [32]byte { return v.key }

func (v *ValidatedIdentity) known() *[32]byte {
	if !v.ok {
		return nil
	}
	return &v.key
}

// AppendRecord is r.AppendBinary(dst), skipping the key check when r's identity is the validated key.
func (v ValidatedIdentity) AppendRecord(dst []byte, r *Record) ([]byte, error) {
	return r.appendBinary(dst, v.known())
}

// VerifyInto is VerifyInto (record checks 1–5), skipping the key check of check 4 when the record's identity is the
// validated key. Verdicts and errors are those of VerifyInto.
func (v ValidatedIdentity) VerifyInto(n *Note, raw []byte) error {
	return verifyInto(n, raw, v.known())
}
