package crypto

import (
	"errors"
	"testing"
)

func TestEncPubSignature(t *testing.T) {
	var alice, mallory UserKeyBundle
	newBundleForTest(t, &alice)
	newBundleForTest(t, &mallory)

	var sig [64]byte
	SignEncPub(&alice, &sig)

	encPub := alice.EncPub.Bytes()

	if err := VerifyEncPub(alice.IdentityPub, alice.KeyID, encPub, sig[:]); err != nil {
		t.Fatalf("valid signature failed verification: %v", err)
	}

	tamperedSig := sig
	tamperedSig[0] ^= 1
	if err := VerifyEncPub(alice.IdentityPub, alice.KeyID, encPub, tamperedSig[:]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("tampered signature: got %v, want %v", err, ErrBadKeySignature)
	}

	tamperedEncPub := append([]byte(nil), encPub...)
	tamperedEncPub[0] ^= 1
	if err := VerifyEncPub(alice.IdentityPub, alice.KeyID, tamperedEncPub, sig[:]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("tampered encryption public key: got %v, want %v", err, ErrBadKeySignature)
	}

	tamperedKeyID := alice.KeyID
	tamperedKeyID[0] ^= 1
	if err := VerifyEncPub(alice.IdentityPub, tamperedKeyID, encPub, sig[:]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("tampered key ID: got %v, want %v", err, ErrBadKeySignature)
	}

	if err := VerifyEncPub(mallory.IdentityPub, alice.KeyID, encPub, sig[:]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("wrong identity public key: got %v, want %v", err, ErrBadKeySignature)
	}

	if err := VerifyEncPub(alice.IdentityPub, alice.KeyID, encPub, sig[:10]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("truncated signature: got %v, want %v", err, ErrBadKeySignature)
	}

	if err := VerifyEncPub(alice.IdentityPub, alice.KeyID, encPub[:10], sig[:]); !errors.Is(err, ErrBadKeySignature) {
		t.Fatalf("truncated encryption public key: got %v, want %v", err, ErrBadKeySignature)
	}
}
