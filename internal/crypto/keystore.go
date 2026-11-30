package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
)

// KeystoreMark separates the keystore encryption key from every other key
// derived from Master_Key.
const KeystoreMark = "SFS-KEYSTORE-KEY-v1"

const keystoreVersion = byte(0x01)

// Plaintext layout: Ed25519 private key (64) || X25519 private key (32) || KeyID (16).
const keystorePlainSize = ed25519.PrivateKeySize + 32 + 16

// ErrBadKeystore is returned for a wrong password and for a damaged file alike.
var ErrBadKeystore = errors.New("sfs: cannot open keystore")

func deriveKeystoreKey(master *[32]byte, out *[32]byte) error {
	key, err := hkdf.Key(sha256.New, master[:], nil, KeystoreMark, len(out))
	if err != nil {
		return err
	}
	defer Zeroize(key)
	copy(out[:], key)
	return nil
}

func keystoreGCM(master *[32]byte) (cipher.AEAD, error) {
	var key [32]byte
	if err := deriveKeystoreKey(master, &key); err != nil {
		return nil, err
	}
	defer Zeroize(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

var keystoreAAD = append([]byte{keystoreVersion}, KeystoreMark...)

// SealKeyBundle encrypts the private keys and key ID for storage on disk.
func SealKeyBundle(b *UserKeyBundle, master *[32]byte, out *[]byte) error {
	if b.EncPriv == nil || len(b.IdentityPriv) != ed25519.PrivateKeySize {
		return errors.New("sfs: incomplete key bundle")
	}

	var plain [keystorePlainSize]byte
	defer Zeroize(plain[:])
	copy(plain[:64], b.IdentityPriv)
	encPriv := b.EncPriv.Bytes()
	copy(plain[64:96], encPriv)
	Zeroize(encPriv)
	copy(plain[96:], b.KeyID[:])

	gcm, err := keystoreGCM(master)
	if err != nil {
		return err
	}
	data := make([]byte, 1+NonceSize, 1+NonceSize+len(plain)+gcm.Overhead())
	data[0] = keystoreVersion
	nonce := data[1:]
	if err := fillRand(nonce); err != nil {
		return err
	}
	*out = gcm.Seal(data, nonce, plain[:], []byte(keystoreAAD))
	return nil
}

// OpenKeyBundle decrypts a stored bundle and rebuilds the public keys.
// out is written only on success. Every failure returns ErrBadKeystore.
func OpenKeyBundle(data []byte, master *[32]byte, out *UserKeyBundle) error {
	const headerSize = 1 + NonceSize
	if len(data) < headerSize+keystorePlainSize+16 || data[0] != keystoreVersion {
		return ErrBadKeystore
	}
	gcm, err := keystoreGCM(master)
	if err != nil {
		return ErrBadKeystore
	}
	plain, err := gcm.Open(nil, data[1:headerSize], data[headerSize:], []byte(keystoreAAD))
	if err != nil {
		return ErrBadKeystore
	}
	defer Zeroize(plain)
	if len(plain) != keystorePlainSize {
		return ErrBadKeystore
	}

	encPriv, err := ecdh.X25519().NewPrivateKey(plain[64:96])
	if err != nil {
		return ErrBadKeystore
	}
	idPriv := ed25519.PrivateKey(append([]byte(nil), plain[:64]...))
	*out = UserKeyBundle{
		IdentityPriv: idPriv,
		IdentityPub:  idPriv.Public().(ed25519.PublicKey),
		EncPriv:      encPriv,
		EncPub:       encPriv.PublicKey(),
		KeyID:        [16]byte(plain[96:]),
	}
	return nil
}
