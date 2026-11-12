package snp02

import "math/big"

// two256 is the constant 2**256, the numerator of a proof's realized value
// D = 2**256 / to_int(H). It is a local copy of the same constant in snp01.
var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// findAllTags returns every tag whose first element equals key. It is a local
// copy of the unexported tag helper in snp01.
func findAllTags(tags [][]string, key string) [][]string {
	var out [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			out = append(out, t)
		}
	}
	return out
}
