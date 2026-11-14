package snp02

import (
	"fmt"
	"math/big"

	"github.com/soprinter/go-sharenote/v3/snp01"
)

// BuildNote assembles a merged note (SNP-02 §Building step 5): the record r — its algorithm an -aux id, identity,
// Z-bit and binding — with the packed proof as its nonce (r's Nonce is ignored). It checks the layout only; verify
// the result with snp01.Verify.
func BuildNote(r snp01.Record, p *Proof) ([]byte, error) {
	if !IsAux(r.Algorithm) {
		return nil, fmt.Errorf("snp02: %q is not an -aux algorithm", r.Algorithm)
	}
	nonce, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r.Nonce = nonce
	return r.MarshalBinary()
}

var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// EstimateRate is SNP-02 §Hashrate from shares: (1/t) · Σ 2^256 / T_i in hashes per second, exactly, over the
// targets of a miner's merged notes in the parent chain's own algorithm, each H once, counted from a block seen
// t > 0 seconds ago. Selecting the notes is the caller's.
func EstimateRate(targets []*big.Int, seconds uint64) (*big.Rat, error) {
	if seconds == 0 {
		return nil, fmt.Errorf("snp02: the window must be longer than 0 seconds")
	}
	sum := new(big.Rat)
	for _, t := range targets {
		if t.Sign() <= 0 {
			return nil, fmt.Errorf("snp02: a target must be positive")
		}
		sum.Add(sum, new(big.Rat).SetFrac(two256, t))
	}
	return sum.Quo(sum, new(big.Rat).SetInt(new(big.Int).SetUint64(seconds))), nil
}
