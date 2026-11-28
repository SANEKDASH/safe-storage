package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func newBundleForTest(t *testing.T, out *UserKeyBundle) {
	err := GenerateUserKeyBundle(out)
	if err != nil {
		t.Fatal(err)
	}
}

func randomDEKForTest(t *testing.T, dek *[DEKSize]byte) {
	err := fillRand(dek[:])
	if err != nil {
		t.Fatal(err)
	}
}

// Test #4: wrong recipient key.
func TestWrongRecipientKey(t *testing.T) {
	var alice, bob, carl UserKeyBundle
	newBundleForTest(t, &alice)
	newBundleForTest(t, &bob)
	newBundleForTest(t, &carl)

	var dek, got [DEKSize]byte
	randomDEKForTest(t, &dek)

	var wrapped WrappedDEK
	err := WrapDEK(&dek, bob.EncPub, bob.KeyID, alice.IdentityPriv, &wrapped)
	if err != nil {
		t.Fatal(err)
	}

	// Carl unwraps with his own private key. Alice's signature is valid.
	err = UnwrapDEK(&wrapped, carl.EncPriv, alice.IdentityPub, &got)
	if err == nil {
		t.Fatal("unwrapping with the wrong recipient key succeeded")
	}
	if got != ([DEKSize]byte{}) {
		t.Fatal("unwrapping with the wrong recipient key modified the output")
	}
}

// Test #5: signature spoofing.
func TestSignatureSpoofing(t *testing.T) {
	var alice, bob UserKeyBundle
	newBundleForTest(t, &alice)
	newBundleForTest(t, &bob)

	var dek, got [DEKSize]byte
	randomDEKForTest(t, &dek)

	var wrapped WrappedDEK
	err := WrapDEK(&dek, bob.EncPub, bob.KeyID, alice.IdentityPriv, &wrapped)
	if err != nil {
		t.Fatal(err)
	}

	wrapped.Signature[0] ^= 1

	err = UnwrapDEK(&wrapped, bob.EncPriv, alice.IdentityPub, &got)
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("UnwrapDEK returned %v, want ErrBadSignature", err)
	}
}

// Test #6: key rotation.
func TestKeyRotation(t *testing.T) {
	var bobV1, bobV2 UserKeyBundle
	newBundleForTest(t, &bobV1)
	newBundleForTest(t, &bobV2)

	// Encrypt the file, wrap the DEK for Bob v1.
	var plain, ct, out []byte
	var h FileHeader
	var dek [DEKSize]byte
	encryptForTest(t, &plain, &h, &ct, &dek)

	var wrappedV1, wrappedV2 WrappedDEK
	err := WrapDEK(&dek, bobV1.EncPub, bobV1.KeyID, bobV1.IdentityPriv, &wrappedV1)
	if err != nil {
		t.Fatal(err)
	}

	// Re-wrap: unwrap with the old private key, wrap for the new public key.
	var rewrapped [DEKSize]byte
	err = UnwrapDEK(&wrappedV1, bobV1.EncPriv, bobV1.IdentityPub, &rewrapped)
	if err != nil {
		t.Fatal(err)
	}

	err = WrapDEK(&rewrapped, bobV2.EncPub, bobV2.KeyID, bobV1.IdentityPriv, &wrappedV2)
	if err != nil {
		t.Fatal(err)
	}
	Zeroize(rewrapped[:])

	// Decrypt with the new private key.
	var final [DEKSize]byte
	err = UnwrapDEK(&wrappedV2, bobV2.EncPriv, bobV1.IdentityPub, &final)
	if err != nil {
		t.Fatal(err)
	}

	err = DecryptFile(&h, ct, &final, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatal("decrypted plaintext does not match original")
	}
}

// Extra: Magic and Version branches of DecryptFile.
func TestHeaderMagicVersion(t *testing.T) {
	var plain, ct, out []byte
	var h FileHeader
	var dek [DEKSize]byte
	encryptForTest(t, &plain, &h, &ct, &dek)

	h.Magic[0] ^= 1
	err := DecryptFile(&h, ct, &dek, &out)
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}

	h.Magic[0] ^= 1 // restore
	h.Version ^= 1
	err = DecryptFile(&h, ct, &dek, &out)
	if !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}
}

// Extra: length checks in UnwrapDEK.
func TestUnwrapBadLengths(t *testing.T) {
	var alice, bob UserKeyBundle
	newBundleForTest(t, &alice)
	newBundleForTest(t, &bob)

	var dek, got [DEKSize]byte
	randomDEKForTest(t, &dek)

	var wrapped WrappedDEK
	err := WrapDEK(&dek, bob.EncPub, bob.KeyID, alice.IdentityPriv, &wrapped)
	if err != nil {
		t.Fatal(err)
	}

	wrapped.CipherDEK = wrapped.CipherDEK[:10]

	err = UnwrapDEK(&wrapped, bob.EncPriv, alice.IdentityPub, &got)
	if !errors.Is(err, ErrBadWrapped) {
		t.Fatalf("expected ErrBadWrapped, got %v", err)
	}
}
