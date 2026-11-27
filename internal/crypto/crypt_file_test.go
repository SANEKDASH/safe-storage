package crypto

import (
	"bytes"
	"testing"
)

const KB = 1024

func encryptForTest(t *testing.T, plain *[]byte, h *FileHeader, ct *[]byte, dek *[DEKSize]byte) {
	*plain = make([]byte, 4*KB)

	err := fillRand(*plain)
	if err != nil {
		t.Fatal(err)
	}

	var kekID [16]byte
	err = fillRand(kekID[:])
	if err != nil {
		t.Fatal(err)
	}

	err = EncryptFile(*plain, kekID, dek, h, ct)
	if err != nil {
		t.Fatal(err)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	var plain, ct, out []byte
	var h FileHeader
	var dek [DEKSize]byte

	encryptForTest(t, &plain, &h, &ct, &dek)

	err := DecryptFile(&h, ct, &dek, &out)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(out, plain) {
		t.Fatal("sfs: plain and out are inconsistant")
	}
}

func TestCiphertextSpoofing(t *testing.T) {
	var plain, ct, out []byte
	var h FileHeader
	var dek [DEKSize]byte

	encryptForTest(t, &plain, &h, &ct, &dek)

	// Spoof ciphertext.
	ct[0] ^= 1

	err := DecryptFile(&h, ct, &dek, &out)
	if err == nil {
		t.Fatal("sfs: no error with spoofed header")
	}
}

func TestHeaderSpoofing(t *testing.T) {
	var plain, ct, out []byte
	var h FileHeader
	var dek [DEKSize]byte

	encryptForTest(t, &plain, &h, &ct, &dek)

	// Spoof header.
	h.KEKKeyID[0] ^= 1

	err := DecryptFile(&h, ct, &dek, &out)
	if err == nil {
		t.Fatal("sfs: no error with spoofed header")
	}
}
