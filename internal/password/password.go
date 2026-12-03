package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	memoryKiB = 64 * 1024
	timeCost  = 3
	threads   = 2
	saltLen   = 16
	keyLen    = 32

	minRunes = 8
	maxBytes = 128
)

var (
	ErrInvalidHash = errors.New("password: invalid hash format")
	ErrTooShort    = errors.New("password: must be at least 8 characters")
	ErrTooLong     = errors.New("password: must be at most 128 bytes")
)

func Validate(plain string) error {
	if utf8.RuneCountInString(plain) < minRunes {
		return ErrTooShort
	}
	if len(plain) > maxBytes {
		return ErrTooLong
	}
	return nil
}

func Hash(plain string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: salt %w", err)
	}
	key := argon2.IDKey([]byte(plain), salt, timeCost, memoryKiB, threads, keyLen)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memoryKiB, timeCost,
		threads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func Verify(plain, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrInvalidHash
	}

	var (
		mem, t uint32
		p      uint8
	)
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, ErrInvalidHash
	}

	got := argon2.IDKey([]byte(plain), salt, t, mem, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

var (
	dummyOnce sync.Once
	dummyHash string
)

func DummyVerify(plain string) {
	dummyOnce.Do(func() {
		dummyHash, _ = Hash("dummy-password-for-timing")
	})
	_, _ = Verify(plain, dummyHash)
}
