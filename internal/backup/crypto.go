package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	// BackupMagic identifies the encrypted MicroOps backup container.
	BackupMagic = "MOBK1"

	backupAAD   = "microops-backup-v1"
	saltLen     = 16
	nonceLen    = 12
	keyLen      = 32
	gcmTagLen   = 16
	argonTime   = uint32(1)
	argonMemory = uint32(64 * 1024) // KiB
	argonThread = uint8(2)
	argonKeyLen = uint32(32)

	// backupHeaderLen is magic (5) + salt (16) + nonce (12).
	backupHeaderLen = len(BackupMagic) + saltLen + nonceLen
)

var (
	// ErrPassphraseRequired is returned when an empty backup passphrase is
	// supplied. Backups are never written unencrypted.
	ErrPassphraseRequired = errors.New("backup passphrase is required")
	// ErrInvalidBackupFormat is returned for truncated files, wrong magic, or
	// malformed headers.
	ErrInvalidBackupFormat = errors.New("invalid backup file format")
	// ErrDecryptFailed deliberately does not distinguish an incorrect
	// passphrase from tampered ciphertext.
	ErrDecryptFailed = errors.New("backup passphrase is incorrect or backup is corrupted")
)

// DeriveKey derives a 32-byte backup key with Argon2id. The parameters are
// fixed by the MOBK1 format: time=1, memory=64 MiB, threads=2, keyLen=32.
func DeriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThread, argonKeyLen)
}

// EncryptBackup encrypts plaintext into the MOBK1 container:
// "MOBK1" || salt(16) || nonce(12) || AES-256-GCM ciphertext+tag.
func EncryptBackup(passphrase, plaintext []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate backup salt: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate backup nonce: %w", err)
	}
	key := DeriveKey(passphrase, salt)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize backup cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize backup GCM: %w", err)
	}
	out := make([]byte, backupHeaderLen, backupHeaderLen+len(plaintext)+gcm.Overhead())
	copy(out, BackupMagic)
	copy(out[len(BackupMagic):], salt)
	copy(out[len(BackupMagic)+saltLen:], nonce)
	out = gcm.Seal(out, nonce, plaintext, []byte(backupAAD))
	return out, nil
}

// ParseBackupHeader validates the magic and minimum length and returns slices
// into blob. The returned slices must not be modified.
func ParseBackupHeader(blob []byte) (salt, nonce, ciphertext []byte, err error) {
	if len(blob) < backupHeaderLen+gcmTagLen {
		return nil, nil, nil, fmt.Errorf("%w: file too short", ErrInvalidBackupFormat)
	}
	if string(blob[:len(BackupMagic)]) != BackupMagic {
		return nil, nil, nil, fmt.Errorf("%w: bad magic", ErrInvalidBackupFormat)
	}
	salt = blob[len(BackupMagic) : len(BackupMagic)+saltLen]
	nonce = blob[len(BackupMagic)+saltLen : backupHeaderLen]
	ciphertext = blob[backupHeaderLen:]
	return salt, nonce, ciphertext, nil
}

// DecryptBackup authenticates and decrypts a MOBK1 container.
func DecryptBackup(passphrase, blob []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	salt, nonce, ciphertext, err := ParseBackupHeader(blob)
	if err != nil {
		return nil, err
	}
	key := DeriveKey(passphrase, salt)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(backupAAD))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// zeroBytes clears sensitive buffers on a best-effort basis.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
