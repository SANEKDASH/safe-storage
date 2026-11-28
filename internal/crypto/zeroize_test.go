package crypto

import (
	"bytes"
	"testing"
)

func TestZeroize(t *testing.T) {
	const size = 64
	buf := make([]byte, size)
	if err := fillRand(buf); err != nil {
		t.Fatalf("fillRand: %v", err)
	}

	if bytes.Equal(buf, make([]byte, size)) {
		t.Fatal("buffer is all zeroes before Zeroize")
	}

	Zeroize(buf)

	for i, b := range buf {
		if b != 0 {
			t.Fatalf("buf[%d] = %02x after Zeroize", i, b)
		}
	}
}
