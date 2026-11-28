package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

type WrappedDEK struct {
	RecipientKeyID [16]byte // UUID публичного ключа получателя
	EphemeralPub   []byte   // 32 байта (эфемерный публичный ключ X25519)
	WrapNonce      []byte   // 12 байт (nonce для шифрования самого DEK)
	CipherDEK      []byte   // 32 + 16 байт (зашифрованный DEK + тег GCM)
	Signature      []byte   // 64 байта (подпись Ed25519 отправителя)
}

const HKDFMark = "SFS-DEK-WRAP-v1"

func deriveWrapKey(secret []byte, salt []byte, key *[32]byte) error {
	derived, err := hkdf.Key(sha256.New, secret, salt, HKDFMark, len(key))
	if err != nil {
		return err
	}
	copy(key[:], derived)
	Zeroize(derived)
	return nil
}

func dekSignPayload(w *WrappedDEK, out *[]byte) {
	*out = make([]byte, 0, len(w.RecipientKeyID)+len(w.EphemeralPub)+len(w.WrapNonce)+len(w.CipherDEK))
	*out = append(*out, w.RecipientKeyID[:]...)
	*out = append(*out, w.EphemeralPub...)
	*out = append(*out, w.WrapNonce...)
	*out = append(*out, w.CipherDEK...)
}

func WrapDEK(
	dek *[DEKSize]byte,
	recipientEncPub *ecdh.PublicKey,
	recipientKeyID [16]byte,
	senderSignPriv ed25519.PrivateKey,
	out *WrappedDEK) error {

	// Generate ephemeral pair.
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	secret, err := eph.ECDH(recipientEncPub)
	if err != nil {
		return err
	}
	defer Zeroize(secret)

	ephPub := eph.PublicKey().Bytes()

	var key [32]byte
	defer Zeroize(key[:])

	err = deriveWrapKey(secret, ephPub, &key)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	err = fillRand(nonce)
	if err != nil {
		return err
	}

	out.EphemeralPub = ephPub
	out.WrapNonce = nonce
	out.CipherDEK = gcm.Seal(nil, nonce, dek[:], nil)
	out.RecipientKeyID = recipientKeyID

	var payload []byte
	dekSignPayload(out, &payload)
	out.Signature = ed25519.Sign(senderSignPriv, payload)
	return nil
}

var ErrBadWrapped = errors.New("sfs: invalid wrapped DEK or sender key size")
var ErrBadSignature = errors.New("sfs: invalid wrapped DEK signature")

func UnwrapDEK(
	wrapped *WrappedDEK,
	myEncPriv *ecdh.PrivateKey,
	senderSignPub ed25519.PublicKey,
	dek *[DEKSize]byte) error {

	if wrapped == nil || myEncPriv == nil || dek == nil {
		return errors.New("sfs: nil DEK unwrap argument")
	}

	if len(wrapped.EphemeralPub) != 32 || len(wrapped.WrapNonce) != NonceSize ||
		len(wrapped.CipherDEK) != DEKSize+16 || len(senderSignPub) != ed25519.PublicKeySize {
		return ErrBadWrapped
	}

	var payload []byte
	dekSignPayload(wrapped, &payload)
	if !ed25519.Verify(senderSignPub, payload, wrapped.Signature) {
		return ErrBadSignature
	}

	ephPub, err := ecdh.X25519().NewPublicKey(wrapped.EphemeralPub)
	if err != nil {
		return err
	}
	secret, err := myEncPriv.ECDH(ephPub)
	if err != nil {
		return err
	}
	defer Zeroize(secret)

	var key [32]byte
	defer Zeroize(key[:])
	if err := deriveWrapKey(secret, wrapped.EphemeralPub, &key); err != nil {
		return err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	var buf [DEKSize]byte
	defer Zeroize(buf[:])
	plaintext, err := gcm.Open(buf[:0], wrapped.WrapNonce, wrapped.CipherDEK, nil)
	if err != nil {
		return err
	}
	copy(dek[:], plaintext)

	return nil
}
