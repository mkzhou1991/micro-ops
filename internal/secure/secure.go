package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("random bytes: %w", err)
	}
	return b, nil
}

func RandomToken(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// LoadOrCreateMasterKey reads a base64 32-byte key from MICROMGR_MASTER_KEY or
// creates dataDir/keys/master.key with 0600 permissions. It never writes the
// key to the database or logs.
func LoadOrCreateMasterKey(envValue, dataDir string) ([]byte, error) {
	if strings.TrimSpace(envValue) != "" {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(envValue))
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(envValue))
		}
		if err != nil || len(key) != 32 {
			return nil, errors.New("MICROMGR_MASTER_KEY must be base64-encoded 32 bytes")
		}
		return key, nil
	}
	path := filepath.Join(dataDir, "keys", "master.key")
	raw, err := os.ReadFile(path)
	if err == nil {
		key, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("invalid master key at %s", path)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key, err := RandomBytes(32)
	if err != nil {
		return nil, err
	}
	enc := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(enc); err != nil {
		_ = f.Close()
		return nil, err
	}
	return key, f.Close()
}

func Encrypt(key []byte, plaintext []byte, aad string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce, err := RandomBytes(gcm.NonceSize())
	if err != nil {
		return "", err
	}
	out := gcm.Seal(nil, nonce, plaintext, []byte(aad))
	payload := append(nonce, out...)
	return "v1:" + base64.StdEncoding.EncodeToString(payload), nil
}

func Decrypt(key []byte, ciphertext string, aad string) ([]byte, error) {
	if !strings.HasPrefix(ciphertext, "v1:") {
		return nil, errors.New("unsupported ciphertext version")
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "v1:"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(payload) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, body := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	return gcm.Open(nil, nonce, body, []byte(aad))
}
