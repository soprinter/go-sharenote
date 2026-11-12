package snp04

import "math/big"

// two256 is the constant 2**256, the numerator of a proof's realized value
// D = 2**256 / to_int(H). It is a local copy of the same constant in snp01.
var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// Local copies of the unexported tag helpers in snp01 (test-helper replication
// pattern applied to the few private production helpers a per-SNP package needs).

func findTag(tags [][]string, key string) []string {
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			return t
		}
	}
	return nil
}

func findAllTags(tags [][]string, key string) [][]string {
	var out [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			out = append(out, t)
		}
	}
	return out
}

func tagValue(tags [][]string, key string) string {
	t := findTag(tags, key)
	if len(t) < 2 {
		return ""
	}
	return t[1]
}
