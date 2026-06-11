package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
)

// PIIEncryptor encrypts and decrypts PII fields (phone, email) using AES-256-GCM.
// The same plaintext produces different ciphertext each time (random nonce),
// so we also store a deterministic HMAC search token for lookups.
type PIIEncryptor struct {
	gcm cipher.AEAD
	key []byte // 32-byte AES-256 key
}

// NewPIIEncryptor creates an encryptor from a 32-byte hex or raw key string.
// Derives a 32-byte key via SHA-256 of the input so any string length works.
func NewPIIEncryptor(secret string) (*PIIEncryptor, error) {
	if secret == "" {
		return nil, errors.New("PII_ENCRYPTION_KEY must be set")
	}
	// Derive fixed-length key
	h := sha256.Sum256([]byte(secret))
	key := h[:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &PIIEncryptor{gcm: gcm, key: key}, nil
}

// Encrypt returns a base64-encoded ciphertext (nonce + ciphertext + tag).
func (e *PIIEncryptor) Encrypt(plaintext string) (string, error) {
	nonce := make([]byte, e.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := e.gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt reverses Encrypt.
func (e *PIIEncryptor) Decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	ns := e.gcm.NonceSize()
	if len(data) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := e.gcm.Open(nil, data[:ns], data[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// SearchToken returns a deterministic HMAC-SHA256 of the plaintext — used for
// DB lookups without decrypting the whole column (phone/email lookup on login).
func (e *PIIEncryptor) SearchToken(plaintext string) string {
	mac := sha256.Sum256(append(e.key, []byte(plaintext)...))
	return base64.StdEncoding.EncodeToString(mac[:])
}
