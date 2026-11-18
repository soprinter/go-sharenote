package snp07

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// The template token an NSP mints for each template (SNP-07 §Blocks step 2, §Receipts; P3F4-2). A client never
// parses it; the NSP reads it back on the token path — a block submitted after a restart, an eviction or a failover —
// where it no longer holds the template. The token carries the template's template_digest under the NSP's own
// authentication, because the digest covers fields no submission holds (the coinbase split, the tree, every
// AuxCommit in full): on the token path the NSP signs the digest its verified token carries, so the receipt names
// the template the client checked and a refusal there stays disprovable.
//
// Format 1, 64 bytes: format (1) ‖ key_id (1) ‖ template_digest (32) ‖ MAC (30), the MAC the first 30 bytes of
// HMAC-SHA256(key, TemplateMACTag ‖ format ‖ key_id ‖ template_digest ‖ input), where input is the NSP's own encoding of
// what the token binds besides the digest (nspd: the canonical "nspd-token-v1" encoding of the client key, group,
// announcement and the masked coinbase, branch and aux digests it recomputes from the submission alone).
const (
	TokenFormat1   = 1
	TokenMACSize   = 30
	TokenSize      = 2 + 32 + TokenMACSize // 64: the largest token a Template carries
	TemplateMACTag = "snp07-token-v1"      // the MAC input's domain tag
	MinTokenKey    = 32                    // bytes of a token key, at least
)

// Token errors: a token the NSP did not mint for this input is no proof (template-unknown).
var (
	ErrTokenForm = errors.New("snp07: token not of a known format")
	ErrTokenKey  = errors.New("snp07: token key unknown, or shorter than 32 bytes")
	ErrTokenMAC  = errors.New("snp07: token MAC does not verify for this submission")
)

func tokenMAC(key []byte, keyID byte, digest *[32]byte, input []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(TemplateMACTag))
	h.Write([]byte{TokenFormat1, keyID})
	h.Write(digest[:])
	h.Write(input)
	return h.Sum(nil)[:TokenMACSize]
}

// MintToken returns the format-1 token of a template whose CheckedTemplate digest is digest (TemplateDigestOf),
// under the token key with id keyID (an explicit, stable id; key at least MinTokenKey bytes).
func MintToken(keyID byte, key []byte, digest [32]byte, input []byte) ([]byte, error) {
	if len(key) < MinTokenKey {
		return nil, ErrTokenKey
	}
	tok := make([]byte, 0, TokenSize)
	tok = append(tok, TokenFormat1, keyID)
	tok = append(tok, digest[:]...)
	return append(tok, tokenMAC(key, keyID, &digest, input)...), nil
}

// OpenToken verifies a token against the input recomputed from the submission and returns the template digest it
// carries — the receipt's template_digest on the token path — and its key id. keys looks a key up by id.
func OpenToken(tok []byte, keys func(id byte) ([]byte, bool), input []byte) ([32]byte, byte, error) {
	var d [32]byte
	if len(tok) != TokenSize || tok[0] != TokenFormat1 {
		return d, 0, ErrTokenForm
	}
	id := tok[1]
	key, ok := keys(id)
	if !ok || len(key) < MinTokenKey {
		return d, id, ErrTokenKey
	}
	copy(d[:], tok[2:34])
	if !hmac.Equal(tok[34:], tokenMAC(key, id, &d, input)) {
		return [32]byte{}, id, ErrTokenMAC
	}
	return d, id, nil
}
