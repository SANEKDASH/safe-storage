package crypto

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
