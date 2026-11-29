package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
)

// AuthKeyMark is the HKDF label that separates Auth_Key from every other key
// derived from the same master key.
const AuthKeyMark = "SFS-AUTH-KEY-v1"

// DeriveAuthKey derives the server-facing Auth_Key from Master_Key.
// The result is written to out, same style as the rest of the package.
func DeriveAuthKey(masterKey *[32]byte, out *[32]byte) error {
	derived, err := hkdf.Key(sha256.New, masterKey[:], nil, AuthKeyMark, 32)
	if err != nil {
		return err
	}
	copy(out[:], derived)
	Zeroize(derived)
	return nil
}
