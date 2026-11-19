package snp07

import (
	"strconv"
	"testing"
	"time"
)

// N2SF-20 (SNPS-0051), attack: an NSP's refusal sets a clock offset that moves the client's clock back (server_time is
// untrusted, the offset unbounded). The sweep mark is reset with the memory, so the identical-call memory keeps its
// 5 s bound: 100 distinct calls a second for 20 s keep at most (signedMemory + 2) s of them, for an offset of -1 h and
// for one back to the epoch (server_time 0).
func TestIdenticalCallMemoryAfterNegativeOffset(t *testing.T) {
	for _, off := range []time.Duration{-time.Hour, -time.Duration(1_800_000_000) * time.Second} {
		local := time.Unix(1_800_000_000, 0)
		c := &Client{Now: func() time.Time { return local }}
		c.stamp("/m", []byte("first"))
		c.SetClockOffset(off)
		for s := range 20 {
			for i := range 100 {
				c.stamp("/m", []byte(strconv.Itoa(s*100+i)))
			}
			local = local.Add(time.Second)
		}
		if n := len(c.signed); n > (signedMemory+2)*100 {
			t.Fatalf("offset %v: %d calls remembered, want at most %d", off, n, (signedMemory+2)*100)
		}
	}
}
