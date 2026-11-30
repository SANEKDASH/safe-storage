package crypto

import (
	"errors"
	"testing"
)

func TestParseFileHeaderRoundTrip(t *testing.T) {
	want := FileHeader{Version: FileHeaderProtoVersion}
	copy(want.Magic[:], FileHeaderMagicBytes)
	if err := fillRand(want.KEKKeyID[:]); err != nil {
		t.Fatal(err)
	}
	if err := fillRand(want.FileNonce[:]); err != nil {
		t.Fatal(err)
	}
	var data [FileHeaderSize]byte
	SerializeFileHeader(&want, &data)
	var got FileHeader
	if err := ParseFileHeader(data[:], &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("parsed header = %+v, want %+v", got, want)
	}
	for i := range data {
		data[i] ^= 0xff
	}
	if got != want {
		t.Fatal("changing the serialized bytes changed the parsed header")
	}
}

func TestParseFileHeaderBadSize(t *testing.T) {
	for _, size := range []int{0, FileHeaderSize - 1, FileHeaderSize + 1} {
		var got FileHeader
		if err := ParseFileHeader(make([]byte, size), &got); !errors.Is(err, ErrBadHeaderSize) {
			t.Errorf("ParseFileHeader with %d bytes: %v", size, err)
		}
		if got != (FileHeader{}) {
			t.Errorf("ParseFileHeader with %d bytes modified the output", size)
		}
	}
}
