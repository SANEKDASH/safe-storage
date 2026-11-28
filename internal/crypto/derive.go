package crypto

import (
	"errors"

	"golang.org/x/crypto/argon2"
)

const SaltSize = 16

var ErrBadSalt = errors.New("sfs: invalid salt length")

func DeriveMasterKey(password []byte, salt []byte, out *[32]byte) error {
	if len(salt) != SaltSize {
		return ErrBadSalt
	}

	// Args: password, salt, time=2, memory=64*1024 KiB, threads=4, key length=32.
	derived := argon2.IDKey(password, salt, 2, 64*1024, 4, 32)
	defer Zeroize(derived)

	copy(out[:], derived)

	return nil
}
