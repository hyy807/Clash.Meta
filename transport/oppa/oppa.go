// Package oppa implements the Oppa / sslhop application layer as used by the
// private nodes:
//
//	TCP:         AUTH_RAW32 || 0x01 || SOCKS_ADDR(destination)
//	UDP channel: AUTH_RAW32 || 0x02
//	UDP frame:   BODY_LEN_BE16 || SOCKS_ADDR(channel) || SOCKS_ADDR(destination) || payload
//
// AUTH_RAW32 is the raw UTF-8 password, exactly 32 bytes: no hashing, no hex
// decoding, no length or version prefix. Addresses are SOCKS5 encoded (type
// first, big-endian port last) — never the VMess layout.
package oppa

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	CommandTCP byte = 0x01
	CommandUDP byte = 0x02
)

const (
	// PasswordSize is the fixed password length required by the reference
	// client: 32 bytes after UTF-8 encoding, not 32 characters.
	PasswordSize = 32
	// MaxUDPBody is the largest body accepted by the reference receiver.
	MaxUDPBody = 2048
)

var (
	ErrInvalidPassword = errors.New("oppa: password must be exactly 32 bytes (UTF-8)")
	ErrInvalidAddress  = errors.New("oppa: invalid destination address")
	ErrFrameTooLarge   = errors.New("oppa: UDP frame body exceeds limit")
)

// ValidatePassword enforces the reference client's fixed-length check.
func ValidatePassword(password string) error {
	if len(password) != PasswordSize {
		return ErrInvalidPassword
	}
	return nil
}

// WriteRequest writes the stream header AUTH_RAW32 || command || SOCKS_ADDR.
func WriteRequest(writer io.Writer, password string, command byte, address []byte) error {
	if len(password) != PasswordSize {
		return ErrInvalidPassword
	}
	if len(address) == 0 {
		return ErrInvalidAddress
	}
	header := make([]byte, 0, PasswordSize+1+len(address))
	header = append(header, password...)
	header = append(header, command)
	header = append(header, address...)
	return writeFull(writer, header)
}

// WriteChannelRequest writes the UDP channel header AUTH_RAW32 || 0x02.
func WriteChannelRequest(writer io.Writer, password string) error {
	if len(password) != PasswordSize {
		return ErrInvalidPassword
	}
	return writeFull(writer, append([]byte(password), CommandUDP))
}

// EncodeUDPFrame encodes one UDP data frame from pre-encoded addresses.
func EncodeUDPFrame(channel []byte, destination []byte, payload []byte) ([]byte, error) {
	if len(channel) == 0 || len(destination) == 0 {
		return nil, ErrInvalidAddress
	}
	bodyLength := len(channel) + len(destination) + len(payload)
	if bodyLength > MaxUDPBody {
		return nil, ErrFrameTooLarge
	}
	frame := make([]byte, 0, 2+bodyLength)
	frame = binary.BigEndian.AppendUint16(frame, uint16(bodyLength))
	frame = append(frame, channel...)
	frame = append(frame, destination...)
	frame = append(frame, payload...)
	return frame, nil
}

// DecodeUDPFrame decodes one frame body; the addresses are returned raw so the
// caller keeps full control over parsing semantics.
func DecodeUDPFrame(body []byte) (channel []byte, destination []byte, payload []byte, err error) {
	if len(body) == 0 {
		return nil, nil, nil, ErrInvalidAddress
	}
	offset := 0
	channel, offset, err = splitAddress(body, offset)
	if err != nil {
		return nil, nil, nil, err
	}
	destination, offset, err = splitAddress(body, offset)
	if err != nil {
		return nil, nil, nil, err
	}
	return channel, destination, body[offset:], nil
}

func splitAddress(body []byte, offset int) ([]byte, int, error) {
	if offset >= len(body) {
		return nil, 0, ErrInvalidAddress
	}
	var length int
	switch body[offset] {
	case 0x01:
		length = 1 + 4 + 2
	case 0x04:
		length = 1 + 16 + 2
	case 0x03:
		if offset+1 >= len(body) {
			return nil, 0, ErrInvalidAddress
		}
		length = 1 + 1 + int(body[offset+1]) + 2
	default:
		return nil, 0, ErrInvalidAddress
	}
	if offset+length > len(body) {
		return nil, 0, ErrInvalidAddress
	}
	return body[offset : offset+length], offset + length, nil
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
