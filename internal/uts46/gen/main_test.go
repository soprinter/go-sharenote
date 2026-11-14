package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	in := `# IdnaMappingTable.txt
# Version: 99.0.0
0000..002C    ; valid      ;      ; NV8    # 1.1  <control-0000>..COMMA
002D..002E    ; valid                      # 1.1  HYPHEN-MINUS..FULL STOP
002F          ; valid      ;      ; NV8    # 1.1  SOLIDUS
0041          ; mapped     ; 0061          # 1.1  LATIN CAPITAL LETTER A
19DA          ; valid      ;      ; XV8    # 5.2  NEW TAI LUE THAM DIGIT ONE
2600..2613    ; valid      ;      ; NV8    # 1.1  BLACK SUN WITH RAYS..SALTIRE
2614..2615    ; valid      ;      ; NV8    # 4.0  UMBRELLA WITH RAIN DROPS..HOT BEVERAGE
`
	var out bytes.Buffer
	if err := generate(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`UnicodeVersion = "99.0.0"`, "{0x0000, 0x002C},\n\t{0x002F, 0x002F},\n\t{0x19DA, 0x19DA},\n\t{0x2600, 0x2615},\n}"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	if err := generate(strings.NewReader("not a table\n"), &out); err == nil {
		t.Fatal("accepted a file that is no IdnaMappingTable")
	}
}
