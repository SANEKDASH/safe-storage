package crypto

import "errors"

type FileHeader struct {
	Magic     [4]byte
	Version   byte
	KEKKeyID  [16]byte
	FileNonce [12]byte
}

const FileHeaderSize = 33

const FileHeaderMagicBytes = "SFS\x01"
const FileHeaderProtoVersion = byte(0x01)

func SerializeFileHeader(h *FileHeader, out *[FileHeaderSize]byte) {
	copy(out[0:4], h.Magic[:])

	out[4] = h.Version

	copy(out[5:21], h.KEKKeyID[:])
	copy(out[21:33], h.FileNonce[:])
}

var ErrBadHeaderSize = errors.New("sfs: bad header size")

// ParseFileHeader is the inverse of SerializeFileHeader.
// It does not validate Magic or Version: DecryptFile does that.
func ParseFileHeader(data []byte, out *FileHeader) error {
	if len(data) != FileHeaderSize {
		return ErrBadHeaderSize
	}
	*out = FileHeader{
		Magic: [4]byte(data[:4]), Version: data[4],
		KEKKeyID: [16]byte(data[5:21]), FileNonce: [12]byte(data[21:]),
	}
	return nil
}
