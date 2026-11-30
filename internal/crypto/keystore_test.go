package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func masterForTest(t *testing.T, out *[32]byte) {
	t.Helper()

	err := fillRand(out[:])
	if err != nil {
		t.Fatal(err)
	}
}

func sealBundleForTest(t *testing.T, b *UserKeyBundle, master *[32]byte) []byte {
	t.Helper()
	var sealed []byte
	if err := SealKeyBundle(b, master, &sealed); err != nil {
		t.Fatal(err)
	}
	return sealed
}

func keystoreForTest(t *testing.T, b *UserKeyBundle, master *[32]byte) []byte {
	t.Helper()
	newBundleForTest(t, b)
	masterForTest(t, master)
	return sealBundleForTest(t, b, master)
}

func TestKeystoreRoundTrip(t *testing.T) {
	var b, got UserKeyBundle
	var master [32]byte
	sealed := keystoreForTest(t, &b, &master)
	if err := OpenKeyBundle(sealed, &master, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.IdentityPriv, got.IdentityPriv) || !bytes.Equal(b.IdentityPub, got.IdentityPub) ||
		b.KeyID != got.KeyID || !bytes.Equal(b.EncPriv.Bytes(), got.EncPriv.Bytes()) ||
		!bytes.Equal(b.EncPub.Bytes(), got.EncPub.Bytes()) {
		t.Fatal("opened bundle differs from original")
	}
}

func TestKeystoreHidesPrivateKeys(t *testing.T) {
	var b UserKeyBundle
	var master [32]byte
	sealed := keystoreForTest(t, &b, &master)
	if bytes.Contains(sealed, b.IdentityPriv) || bytes.Contains(sealed, b.EncPriv.Bytes()) {
		t.Fatal("sealed bundle contains a plaintext private key")
	}
}

func TestKeystoreFreshNonce(t *testing.T) {
	var b UserKeyBundle
	var master [32]byte
	first := keystoreForTest(t, &b, &master)
	second := sealBundleForTest(t, &b, &master)
	if bytes.Equal(first, second) {
		t.Fatal("sealing the same bundle twice produced identical bytes")
	}
}

func TestKeystoreWrongMaster(t *testing.T) {
	var b, got UserKeyBundle
	var master [32]byte
	sealed := keystoreForTest(t, &b, &master)
	master[0] ^= 1
	if err := OpenKeyBundle(sealed, &master, &got); !errors.Is(err, ErrBadKeystore) {
		t.Fatalf("open with wrong master key: %v", err)
	}
	if got.IdentityPriv != nil || got.IdentityPub != nil || got.EncPriv != nil ||
		got.EncPub != nil || got.KeyID != ([16]byte{}) {
		t.Fatal("failed open modified the output bundle")
	}
}

func TestKeystoreTampered(t *testing.T) {
	var b UserKeyBundle
	var master [32]byte
	sealed := keystoreForTest(t, &b, &master)
	for _, offset := range []int{0, 1, 1 + NonceSize, len(sealed) - 1} {
		tampered := bytes.Clone(sealed)
		tampered[offset] ^= 1
		got := b
		if err := OpenKeyBundle(tampered, &master, &got); !errors.Is(err, ErrBadKeystore) {
			t.Fatalf("open with byte %d changed: %v", offset, err)
		}
		if !bytes.Equal(got.IdentityPriv, b.IdentityPriv) || !bytes.Equal(got.IdentityPub, b.IdentityPub) ||
			got.EncPriv != b.EncPriv || got.EncPub != b.EncPub || got.KeyID != b.KeyID {
			t.Fatalf("failed open with byte %d changed modified the output bundle", offset)
		}
	}
}

func TestKeystoreTruncated(t *testing.T) {
	var b, got UserKeyBundle
	var master [32]byte
	sealed := keystoreForTest(t, &b, &master)
	for _, data := range [][]byte{nil, {}, sealed[:len(sealed)-1]} {
		if err := OpenKeyBundle(data, &master, &got); !errors.Is(err, ErrBadKeystore) {
			t.Fatalf("open with %d bytes: %v", len(data), err)
		}
	}
}
