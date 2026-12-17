package vault

import (
	"bufio"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	metaFile      = ".vaultlock"
	blobExt       = ".vlock"
	blobMagic     = "VLK2"
	chunkSize     = 64 * 1024 // 64 KiB streaming chunks
	maxHeaderSize = 64 * 1024 // 64 KiB max encrypted header

	aadWrapPass     = "vlk2-wrap-pass"
	aadWrapRecovery = "vlk2-wrap-recovery"

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
)

type VaultMeta struct {
	Version           int    `json:"version"`
	Time              uint32 `json:"time"`
	Memory            uint32 `json:"memory"`
	Threads           uint8  `json:"threads"`
	PassSalt          []byte `json:"pass_salt"`
	WrappedByPass     []byte `json:"wrapped_by_pass"`
	RecoverySalt      []byte `json:"recovery_salt"`
	WrappedByRecovery []byte `json:"wrapped_by_recovery"`
}

// --- Streaming Chunk AEAD Engine ---

func encryptFileStreaming(aead cipher.AEAD, srcPath, dstBlobPath string, fileID []byte, relSlash string, perm fs.FileMode) error {
	src, err := regular(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmpPath := dstBlobPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(dst, chunkSize*2)

	cleanup := func() {
		dst.Close()
		_ = os.Remove(tmpPath)
	}

	noncePrefix, err := randomBytes(16)
	if err != nil {
		cleanup()
		return err
	}

	// Pack & encrypt file header (chunkIndex = 0)
	pathBytes := []byte(relSlash)
	hdrPlain := make([]byte, 8+len(pathBytes))
	defer clear(hdrPlain)
	binary.BigEndian.PutUint32(hdrPlain[0:4], uint32(len(pathBytes)))
	copy(hdrPlain[4:4+len(pathBytes)], pathBytes)
	binary.BigEndian.PutUint32(hdrPlain[4+len(pathBytes):8+len(pathBytes)], uint32(perm))

	hdrNonce := makeChunkNonce(noncePrefix, 0)
	hdrAAD := makeHeaderAAD(fileID)
	hdrCipher := aead.Seal(nil, hdrNonce, hdrPlain, hdrAAD)

	// Write blob header: [4B magic][16B noncePrefix][4B hdrLen][hdrCipher]
	if _, err := bw.WriteString(blobMagic); err != nil {
		cleanup()
		return err
	}
	if _, err := bw.Write(noncePrefix); err != nil {
		cleanup()
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(hdrCipher)))
	if _, err := bw.Write(lenBuf[:]); err != nil {
		cleanup()
		return err
	}
	if _, err := bw.Write(hdrCipher); err != nil {
		cleanup()
		return err
	}

	// Stream content in 64 KiB chunks (chunkIndex starts at 1)
	br := bufio.NewReaderSize(src, chunkSize)
	buf := make([]byte, chunkSize)
	defer clear(buf)
	var chunkIndex uint64 = 1

	for {
		n, readErr := io.ReadFull(br, buf)
		var isFinal byte

		switch {
		case readErr == io.EOF && chunkIndex == 1:
			isFinal = 1 // 0-byte empty file
		case readErr == io.ErrUnexpectedEOF:
			isFinal = 1
		case readErr == nil:
			if _, pErr := br.Peek(1); pErr == io.EOF {
				isFinal = 1
			} else if pErr != nil {
				cleanup()
				return pErr
			}
		default:
			cleanup()
			return readErr
		}

		nonce := makeChunkNonce(noncePrefix, chunkIndex)
		aad := makeChunkAAD(fileID, chunkIndex, isFinal)
		ct := aead.Seal(nil, nonce, buf[:n], aad)

		var frameHdr [5]byte
		frameHdr[0] = isFinal
		binary.BigEndian.PutUint32(frameHdr[1:5], uint32(len(ct)))

		if _, err := bw.Write(frameHdr[:]); err != nil {
			cleanup()
			return err
		}
		if _, err := bw.Write(ct); err != nil {
			cleanup()
			return err
		}

		if isFinal == 1 {
			break
		}
		chunkIndex++
	}

	if err := bw.Flush(); err != nil {
		cleanup()
		return err
	}
	if err := dst.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dstBlobPath)
}

func readAndDecryptHeader(aead cipher.AEAD, r io.Reader, fileID []byte) (string, fs.FileMode, []byte, error) {
	var prefix [24]byte // 4B magic + 16B noncePrefix + 4B hdrLen
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return "", 0, nil, fmt.Errorf("reading blob prefix: %w", err)
	}
	if string(prefix[0:4]) != blobMagic {
		return "", 0, nil, errors.New("unsupported blob magic")
	}

	noncePrefix := append([]byte(nil), prefix[4:20]...)
	hdrLen := binary.BigEndian.Uint32(prefix[20:24])
	if hdrLen < chacha20poly1305.Overhead || hdrLen > maxHeaderSize {
		return "", 0, nil, errors.New("invalid header length")
	}

	hdrCipher := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdrCipher); err != nil {
		return "", 0, nil, fmt.Errorf("reading header: %w", err)
	}

	hdrPlain, err := aead.Open(nil, makeChunkNonce(noncePrefix, 0), hdrCipher, makeHeaderAAD(fileID))
	if err != nil {
		return "", 0, nil, errors.New("header authentication failed")
	}
	defer clear(hdrPlain)
	if len(hdrPlain) < 8 {
		return "", 0, nil, errors.New("corrupted header payload")
	}

	pathLen := binary.BigEndian.Uint32(hdrPlain[0:4])
	if uint64(len(hdrPlain)) != 8+uint64(pathLen) {
		return "", 0, nil, errors.New("corrupted header path length")
	}

	relSlash := string(hdrPlain[4 : 4+pathLen])
	perm := fs.FileMode(binary.BigEndian.Uint32(hdrPlain[4+pathLen:8+pathLen])) & fs.ModePerm
	return relSlash, perm, noncePrefix, nil
}

func decryptChunks(aead cipher.AEAD, r io.Reader, w io.Writer, fileID, noncePrefix []byte) error {
	maxFrameLen := uint32(chunkSize + chacha20poly1305.Overhead)
	var chunkIndex uint64 = 1
	var frameHdr [5]byte

	for {
		if _, err := io.ReadFull(r, frameHdr[:]); err != nil {
			return fmt.Errorf("unexpected EOF before final chunk: %w", err)
		}
		isFinal := frameHdr[0]
		if isFinal != 0 && isFinal != 1 {
			return errors.New("invalid chunk flag")
		}
		ctLen := binary.BigEndian.Uint32(frameHdr[1:5])
		if ctLen < chacha20poly1305.Overhead || ctLen > maxFrameLen {
			return errors.New("invalid chunk size")
		}

		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(r, ct); err != nil {
			return fmt.Errorf("truncated chunk %d: %w", chunkIndex, err)
		}

		plain, err := aead.Open(nil, makeChunkNonce(noncePrefix, chunkIndex), ct, makeChunkAAD(fileID, chunkIndex, isFinal))
		if err != nil {
			return fmt.Errorf("tampered or corrupted chunk %d", chunkIndex)
		}
		if len(plain) > 0 {
			n, err := w.Write(plain)
			clear(plain)
			if err == nil && n != len(plain) {
				return io.ErrShortWrite
			}
			if err != nil {
				return err
			}
		}

		if isFinal == 1 {
			var extra [1]byte
			if n, err := r.Read(extra[:]); n > 0 || (err != nil && err != io.EOF) {
				return errors.New("unexpected trailing data after final chunk")
			}
			return nil
		}
		chunkIndex++
	}
}

// --- Key Wrapping & Helpers ---

func wrapMasterKey(masterKey, secret, salt []byte, t, m uint32, p uint8, aad string) ([]byte, error) {
	kek := argon2.IDKey(secret, salt, t, m, p, chacha20poly1305.KeySize)
	defer clear(kek)

	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(chacha20poly1305.NonceSizeX)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, masterKey, []byte(aad)), nil
}

func unwrapMasterKey(wrapped, secret, salt []byte, t, m uint32, p uint8, aad string) ([]byte, error) {
	if len(wrapped) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("corrupted wrapped key")
	}
	kek := argon2.IDKey(secret, salt, t, m, p, chacha20poly1305.KeySize)
	defer clear(kek)

	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, wrapped[:chacha20poly1305.NonceSizeX], wrapped[chacha20poly1305.NonceSizeX:], []byte(aad))
}

func makeChunkNonce(prefix []byte, index uint64) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	copy(nonce[0:16], prefix)
	binary.BigEndian.PutUint64(nonce[16:24], index)
	return nonce
}

func makeHeaderAAD(fileID []byte) []byte {
	aad := make([]byte, 8+16)
	copy(aad[0:8], "VLK2-HDR")
	copy(aad[8:24], fileID)
	return aad
}

func makeChunkAAD(fileID []byte, index uint64, isFinal byte) []byte {
	aad := make([]byte, 8+16+8+1)
	copy(aad[0:8], "VLK2-CHK")
	copy(aad[8:24], fileID)
	binary.BigEndian.PutUint64(aad[24:32], index)
	aad[32] = isFinal
	return aad
}

func parseBlobID(name string) ([]byte, error) {
	id, err := hex.DecodeString(strings.TrimSuffix(name, blobExt))
	if err != nil || len(id) != 16 {
		return nil, fmt.Errorf("invalid blob filename: %s", name)
	}
	return id, nil
}

func formatRecoveryKey(raw []byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var parts []string
	for i := 0; i < len(enc); i += 4 {
		parts = append(parts, enc[i:i+4])
	}
	return strings.Join(parts, "-")
}

func parseRecoveryKey(input string) ([]byte, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(input), "-", ""))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(raw) != 20 {
		clear(raw)
		return nil, errors.New("invalid recovery key format")
	}
	return raw, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
