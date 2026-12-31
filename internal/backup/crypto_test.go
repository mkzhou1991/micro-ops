package backup

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	passphrase := []byte("correct horse battery staple")
	plaintext := []byte("plaintext backup archive bytes \x00\x01\x02")
	enc, err := EncryptBackup(passphrase, plaintext)
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte(BackupMagic)) {
		t.Fatalf("missing magic prefix: %q", enc[:len(BackupMagic)])
	}
	if got, want := len(enc), backupHeaderLen+len(plaintext)+gcmTagLen; got != want {
		t.Fatalf("encrypted length = %d, want %d", got, want)
	}
	if bytes.Contains(enc, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	enc2, err := EncryptBackup(passphrase, plaintext)
	if err != nil {
		t.Fatalf("second EncryptBackup: %v", err)
	}
	if bytes.Equal(enc, enc2) {
		t.Fatal("two encryptions produced identical output (salt/nonce not random)")
	}
	dec, err := DecryptBackup(passphrase, enc)
	if err != nil {
		t.Fatalf("DecryptBackup: %v", err)
	}
	if !bytes.Equal(dec, plaintext) {
		t.Fatalf("decrypted plaintext mismatch")
	}
}

func TestEncryptEmptyPlaintextRoundTrip(t *testing.T) {
	passphrase := []byte("passphrase-for-empty")
	enc, err := EncryptBackup(passphrase, nil)
	if err != nil {
		t.Fatalf("EncryptBackup empty: %v", err)
	}
	if len(enc) != backupHeaderLen+gcmTagLen {
		t.Fatalf("unexpected empty ciphertext length %d", len(enc))
	}
	dec, err := DecryptBackup(passphrase, enc)
	if err != nil {
		t.Fatalf("DecryptBackup empty: %v", err)
	}
	if len(dec) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(dec))
	}
}

func TestEncryptRejectsEmptyPassphrase(t *testing.T) {
	if _, err := EncryptBackup(nil, []byte("data")); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("EncryptBackup(nil) error = %v, want ErrPassphraseRequired", err)
	}
	if _, err := EncryptBackup([]byte{}, []byte("data")); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("EncryptBackup(empty) error = %v, want ErrPassphraseRequired", err)
	}
	enc, err := EncryptBackup([]byte("some-passphrase"), []byte("data"))
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}
	if _, err := DecryptBackup(nil, enc); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("DecryptBackup(nil) error = %v, want ErrPassphraseRequired", err)
	}
}

func TestDecryptRejectsWrongPassphrase(t *testing.T) {
	enc, err := EncryptBackup([]byte("right-passphrase-123"), []byte("top secret payload"))
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}
	dec, err := DecryptBackup([]byte("wrong-passphrase-456"), enc)
	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("DecryptBackup(wrong) error = %v, want ErrDecryptFailed", err)
	}
	if dec != nil {
		t.Fatalf("wrong passphrase returned plaintext")
	}
}

func TestDecryptRejectsTamperedContainer(t *testing.T) {
	passphrase := []byte("tamper-test-passphrase")
	plaintext := []byte("authenticated payload that must not be modified")
	enc, err := EncryptBackup(passphrase, plaintext)
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr error
	}{
		{
			name: "flip-ciphertext",
			mutate: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				out[len(out)-1] ^= 0x01
				return out
			},
			wantErr: ErrDecryptFailed,
		},
		{
			name: "flip-nonce",
			mutate: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				out[len(BackupMagic)+saltLen] ^= 0x80
				return out
			},
			wantErr: ErrDecryptFailed,
		},
		{
			name: "flip-salt",
			mutate: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				out[len(BackupMagic)] ^= 0x40
				return out
			},
			wantErr: ErrDecryptFailed,
		},
		{
			name: "bad-magic",
			mutate: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				out[0] = 'X'
				return out
			},
			wantErr: ErrInvalidBackupFormat,
		},
		{
			name: "truncated-tag",
			mutate: func(b []byte) []byte {
				return append([]byte(nil), b[:len(b)-1]...)
			},
			wantErr: ErrDecryptFailed,
		},
		{
			name: "too-short",
			mutate: func(b []byte) []byte {
				return append([]byte(nil), b[:backupHeaderLen+gcmTagLen-1]...)
			},
			wantErr: ErrInvalidBackupFormat,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.mutate(enc)
			dec, err := DecryptBackup(passphrase, tampered)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecryptBackup error = %v, want %v", err, tc.wantErr)
			}
			if dec != nil {
				t.Fatal("tampered container returned plaintext")
			}
		})
	}
}

func TestParseBackupHeader(t *testing.T) {
	enc, err := EncryptBackup([]byte("header-passphrase"), []byte("header payload"))
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}
	salt, nonce, ciphertext, err := ParseBackupHeader(enc)
	if err != nil {
		t.Fatalf("ParseBackupHeader: %v", err)
	}
	if len(salt) != saltLen || len(nonce) != nonceLen {
		t.Fatalf("salt/nonce lengths = %d/%d", len(salt), len(nonce))
	}
	if len(ciphertext) != len(enc)-backupHeaderLen {
		t.Fatalf("ciphertext length = %d", len(ciphertext))
	}
	if _, _, _, err := ParseBackupHeader([]byte("MOBK1")); !errors.Is(err, ErrInvalidBackupFormat) {
		t.Fatalf("short header error = %v", err)
	}
}

func TestDeriveKeyDeterministicAndLength(t *testing.T) {
	salt := []byte("0123456789abcdef")
	k1 := DeriveKey([]byte("passphrase"), salt)
	k2 := DeriveKey([]byte("passphrase"), salt)
	if len(k1) != keyLen {
		t.Fatalf("key length = %d", len(k1))
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("DeriveKey is not deterministic")
	}
	k3 := DeriveKey([]byte("passphrasE"), salt)
	if bytes.Equal(k1, k3) {
		t.Fatal("different passphrases produced the same key")
	}
}
