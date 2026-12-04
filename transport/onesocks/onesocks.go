// Package onesocks implements the Heysocks `type: os` (OneSocks) data plane: a
// plain TCP stream whose first block, in both directions, is
//
//	01 || P:u8 || random_padding[P] || H[16] || 0x10 || IV[16] || ciphertext
//
// with
//
//	H         = MD5(password || "_onesocks")
//	K         = MD5 chain over the raw password bytes
//	plaintext = SOCKS_ADDR(destination) || payload
//
// Each direction announces its own random IV in band and keeps one continuous
// AES-CTR counter which is never reset between writes.
package onesocks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
)

const (
	// ProtocolSalt is the OneSocks KDF/MAC suffix.
	ProtocolSalt = "_onesocks"
	// IVSize is the AES-CTR IV length announced in the header block.
	IVSize = 16
	// HeaderHMACSize is the length of H.
	HeaderHMACSize = 16
	// FrameMagic is the first byte of the request and response blocks.
	FrameMagic = 0x01
)

var cipherKeySize = map[string]int{
	"AES-128-CTR": 16,
	"AES-192-CTR": 24,
	"AES-256-CTR": 32,
}

// CipherKeySize resolves an algorithm name to its key length. An empty name
// defaults to AES-128-CTR, matching the reference nodes.
func CipherKeySize(cipherName string) (int, error) {
	name := strings.ToUpper(strings.TrimSpace(cipherName))
	if name == "" {
		name = "AES-128-CTR"
	}
	keySize, loaded := cipherKeySize[name]
	if !loaded {
		return 0, errors.New("onesocks: unsupported cipher " + cipherName)
	}
	return keySize, nil
}

// Kdf derives keySize bytes with the MD5 chain D0 = empty, Di = MD5(D(i-1) || seed).
func Kdf(seed []byte, keySize int) []byte {
	key := make([]byte, 0, keySize+md5.Size)
	var previous []byte
	for len(key) < keySize {
		hash := md5.New()
		hash.Write(previous)
		hash.Write(seed)
		previous = hash.Sum(nil)
		key = append(key, previous...)
	}
	return key[:keySize]
}

// PasswordKey derives the stream key. The password is used as raw bytes, never
// hex decoded, even when it looks like hex.
func PasswordKey(password string, keySize int) []byte {
	return Kdf([]byte(password), keySize)
}

// PasswordHMAC is H: the raw 16 bytes of MD5(password || "_onesocks").
// It is not HMAC-MD5.
func PasswordHMAC(password string) []byte {
	sum := md5.Sum([]byte(password + ProtocolSalt))
	return sum[:]
}

// NewCTR builds the AES-CTR stream for one direction.
func NewCTR(key []byte, iv []byte) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != IVSize {
		return nil, errors.New("onesocks: invalid iv length")
	}
	return cipher.NewCTR(block, iv), nil
}

// RandomIV returns a fresh 16 byte IV.
func RandomIV() ([]byte, error) {
	iv := make([]byte, IVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return iv, nil
}

// PaddingRange is the inclusive lower / exclusive upper padding window: "8-64"
// yields 8..63 bytes.
type PaddingRange struct {
	Min int
	Max int
}

// ParsePadding parses "min-max". An empty or degenerate window means no padding.
func ParsePadding(spec string) (PaddingRange, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return PaddingRange{}, nil
	}
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return PaddingRange{}, errors.New("onesocks: padding must look like xx-xx")
	}
	lower, minErr := strconv.Atoi(strings.TrimSpace(parts[0]))
	if minErr != nil {
		return PaddingRange{}, errors.New("onesocks: padding minimum: " + minErr.Error())
	}
	upper, maxErr := strconv.Atoi(strings.TrimSpace(parts[1]))
	if maxErr != nil {
		return PaddingRange{}, errors.New("onesocks: padding maximum: " + maxErr.Error())
	}
	if lower < 0 || upper > 255 {
		return PaddingRange{}, errors.New("onesocks: padding bounds out of range: " + spec)
	}
	if upper-lower <= 0 {
		return PaddingRange{}, nil
	}
	return PaddingRange{Min: lower, Max: upper}, nil
}

// Pick returns a random padding length inside the window.
func (r PaddingRange) Pick() int {
	if r.Max-r.Min <= 0 {
		return 0
	}
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return r.Min
	}
	return r.Min + int(binary.BigEndian.Uint32(raw[:])%uint32(r.Max-r.Min))
}

// BuildHeader returns 01 || P || padding || H || 0x10 || IV.
func BuildHeader(hmac []byte, padding int, iv []byte) ([]byte, error) {
	if len(hmac) != HeaderHMACSize {
		return nil, errors.New("onesocks: invalid hmac length")
	}
	if len(iv) != IVSize {
		return nil, errors.New("onesocks: invalid iv length")
	}
	if padding < 0 || padding > 255 {
		return nil, errors.New("onesocks: invalid padding length")
	}
	header := make([]byte, 0, 2+padding+HeaderHMACSize+1+IVSize)
	header = append(header, FrameMagic, byte(padding))
	if padding > 0 {
		randomPadding := make([]byte, padding)
		if _, err := rand.Read(randomPadding); err != nil {
			return nil, err
		}
		header = append(header, randomPadding...)
	}
	header = append(header, hmac...)
	header = append(header, byte(IVSize))
	header = append(header, iv...)
	return header, nil
}
