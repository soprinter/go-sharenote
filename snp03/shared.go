package snp03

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

func countTags(tags [][]string, key string) int {
	n := 0
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			n++
		}
	}
	return n
}

func tagValue(tags [][]string, key string) string {
	t := findTag(tags, key)
	if len(t) < 2 {
		return ""
	}
	return t[1]
}
