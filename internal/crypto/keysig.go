package crypto

import (
	"crypto/ed25519"
	"errors"
)

// EncPubSigMark separates signatures over encryption public keys from every
// other thing the Identity key signs.
const EncPubSigMark = "SFS-ENCPUB-SIG-v1"

var ErrBadKeySignature = errors.New("bad key signature")

// encPubSigPayload builds mark || keyID || encPub into out.
func encPubSigPayload(keyID [16]byte, encPub []byte, out *[]byte) {
	payload := make([]byte, 0, len(EncPubSigMark)+len(keyID)+len(encPub))
	payload = append(payload, EncPubSigMark...)
	payload = append(payload, keyID[:]...)
	*out = append(payload, encPub...)
}

// SignEncPub signs the bundle's EncPub together with its KeyID.
func SignEncPub(b *UserKeyBundle, out *[ed25519.SignatureSize]byte) {
	var payload []byte
	encPubSigPayload(b.KeyID, b.EncPub.Bytes(), &payload)
	copy(out[:], ed25519.Sign(b.IdentityPriv, payload))
}

// VerifyEncPub checks the signature before anyone trusts encPub.
func VerifyEncPub(identityPub ed25519.PublicKey, keyID [16]byte, encPub []byte, sig []byte) error {
	if len(identityPub) != ed25519.PublicKeySize || len(encPub) != 32 || len(sig) != ed25519.SignatureSize {
		return ErrBadKeySignature
	}
	var payload []byte
	encPubSigPayload(keyID, encPub, &payload)
	if !ed25519.Verify(identityPub, payload, sig) {
		return ErrBadKeySignature
	}

	return nil
}
