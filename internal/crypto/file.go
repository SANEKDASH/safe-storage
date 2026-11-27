package crypto

import (
	"crypto/aes"
	"crypto/cipher"
)

func sealPlaintext(h *FileHeader, dek *[DEKSize]byte, plaintext []byte, out *[]byte) error {
	block, err := aes.NewCipher(dek[:])
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	var serializedHeader [FileHeaderSize]byte
	SerializeFileHeader(h, &serializedHeader)

	*out = gcm.Seal(nil, h.FileNonce[:], plaintext, serializedHeader[:])

	return nil
}

func EncryptFile(plaintext []byte, kekID [16]byte, dek *[DEKSize]byte, h *FileHeader, ciphertext *[]byte) error {
	var nonce [NonceSize]byte

	if err := createNonce(&nonce); err != nil {
		return err
	}

	if err := createDek(dek); err != nil {
		return err
	}

	copy(h.Magic[:], FileHeaderMagicBytes)
	h.Version = FileHeaderProtoVersion
	copy(h.KEKKeyID[:], kekID[:])
	copy(h.FileNonce[:], nonce[:])

	if err := sealPlaintext(h, dek, plaintext, ciphertext); err != nil {
		return err
	}

	return nil
}

func DecryptFile(h *FileHeader, ciphertext []byte, dek *[DEKSize]byte, plaintext *[]byte) error {
	if string(h.Magic[:]) != FileHeaderMagicBytes {
		return ErrBadMagic
	}

	if h.Version != FileHeaderProtoVersion {
		return ErrBadVersion
	}

	var serializedHeader [FileHeaderSize]byte
	SerializeFileHeader(h, &serializedHeader)

	block, err := aes.NewCipher(dek[:])
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	res, err := gcm.Open(nil, h.FileNonce[:], ciphertext, serializedHeader[:])
	if err != nil {
		return err
	}

	*plaintext = res
	return nil
}
