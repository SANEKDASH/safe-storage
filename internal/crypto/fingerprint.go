package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// FingerprintMark separates fingerprints from every other hash in the project.
const FingerprintMark = "SFS-FINGERPRINT-v1"

// Fingerprint writes a human-readable fingerprint of an Identity public key to out:
// SHA-256(mark || identityPub) as 16 groups of 4 uppercase hex characters.
func Fingerprint(identityPub []byte, out *string) {
	h := sha256.New()
	h.Write([]byte(FingerprintMark))
	h.Write(identityPub)
	digits := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	var grouped strings.Builder
	grouped.Grow(len(digits) + len(digits)/4 - 1)
	for i := 0; i < len(digits); i += 4 {
		if i != 0 {
			grouped.WriteByte(' ')
		}
		grouped.WriteString(digits[i : i+4])
	}
	*out = grouped.String()
}

// FingerprintsEqual compares normalized fingerprints in constant time.
func FingerprintsEqual(a, b string) bool {
	a = strings.ToUpper(strings.ReplaceAll(a, " ", ""))
	b = strings.ToUpper(strings.ReplaceAll(b, " ", ""))
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
