// Package urlprobes holds the endpoint-url spellings the SNP-03 grammar is tested on (P3R2-ATT-08): snp03's tests
// and the vector generator share them.
package urlprobes

// Endpoint are spellings of an SNP-03 endpoint url and whether snp03.IsEndpointURL accepts each: the cases general URL
// parsers disagree on (P3R2-ATT-08). The vectors and every SDK's tests share them.
func Endpoint() map[string]bool {
	return map[string]bool{
		"https://nsp1.example.com":           true,
		"https://nsp1.example.com:8443":      true,
		"https://nsp1.example.com:1":         true,
		"https://nsp1.example.com:65535":     true,
		"https://xn--hxajbheg2az3al.example": true,
		"https://192.0.2.1":                  true,
		"https://[2001:db8::1]":              true,
		"https://[2001:db8::1]:8443":         true,
		"https://[::1]":                      true,
		"https://nsp1.exаmple.com":           false, // Cyrillic а
		"https://hé.com":                     false,
		"https://[fe80::1%25eth0]":           false, // a zone
		"https://[fe80::1%eth0]":             false,
		"https://[2001:DB8::1]":              false, // not lowercase
		"https://[2001:db8:0:0:0:0:0:1]":     false, // not compressed
		"https://[::ffff:1.2.3.4]":           false, // embedded IPv4
		"https://[::ffff:102:304]":           false, // IPv4-mapped
		"https://[1.2.3.4]":                  false,
		"https://[v1.x]":                     false,
		"https://h.com ":                     false,
		"https://h.com ":                     false,
		"https://nsp1.example.com\u0000":     false,
		"https://h:abc":                      false,
		"https://h:-1":                       false,
		"https://h:+1":                       false,
		"https://h.com:1:2":                  false,
		"https://h.com:0":                    false,
		"https://h.com:08443":                false,
		"https://h.com:65536":                false,
		"https://h.com:":                     false,
		"https://h%41.com":                   false,
		"https://h%zz.com":                   false,
		"https://h\\x.com":                   false,
		"https://h.com\\":                    false,
		"https://h.com\u007f":                false,
		"https://h.com%":                     false,
		"https://%00":                        false,
		"https://h.com:０":                    false, // fullwidth 0
		"https://NSP1.example.com":           false, // not lowercase
		"https://nsp1.example.com.":          false, // trailing dot
		"https://nsp1..example.com":          false,
		"https://-nsp.example.com":           false,
		"https://nsp-.example.com":           false,
		"https://nsp_1.example.com":          false,
		"https://nsp1.example.com/":          false,
		"https://nsp1.example.com/v1":        false,
		"https://nsp1.example.com?x=1":       false,
		"https://nsp1.example.com#a":         false,
		"https://user@nsp1.example.com":      false,
		"http://nsp1.example.com":            false,
		"HTTPS://nsp1.example.com":           false,
		"https://":                           false,
		"https://:443":                       false,
		"":                                   false,
	}
}
