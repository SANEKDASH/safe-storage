package crypto

import (
	"errors"
)

const DEKSize = 32
const NonceSize = 12

func Zeroize(b []byte) {
	clear(b)
}

var ErrBadMagic = errors.New("sfs: bad magic bytes")
var ErrBadVersion = errors.New("sfs: unsupported version")
