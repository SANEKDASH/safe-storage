package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
)

type UserKeyBundle struct {
	IdentityPriv ed25519.PrivateKey
	IdentityPub  ed25519.PublicKey
	EncPriv      *ecdh.PrivateKey // X25519
	EncPub       *ecdh.PublicKey  // X25519
	KeyID        [16]byte
}

func GenerateUserKeyBundle(out *UserKeyBundle) error {
	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	encPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	if err := fillRand(out.KeyID[:]); err != nil {
		return err
	}
	encPub := encPriv.PublicKey()
	out.IdentityPriv = idPriv
	out.IdentityPub = idPub
	out.EncPriv = encPriv
	out.EncPub = encPub

	return nil
}
