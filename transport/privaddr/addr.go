// Package privaddr encodes destinations in the SOCKS5 layout used by every
// private protocol in this tree: type byte first, big-endian port last.
//
// Do not reuse it for X365/VMess style addresses (port first, different type
// bytes); those live in the vless and vmess transports.
package privaddr

import (
	"errors"
	"net/netip"
)

const (
	TypeIPv4   byte = 0x01
	TypeDomain byte = 0x03
	TypeIPv6   byte = 0x04
)

var ErrInvalidAddress = errors.New("privaddr: invalid destination address")

// Append appends one SOCKS5 address to buffer. host is used when ip is not set.
func Append(buffer []byte, ip netip.Addr, host string, port uint16) ([]byte, error) {
	switch {
	case host != "":
		if len(host) > 255 {
			return nil, ErrInvalidAddress
		}
		buffer = append(buffer, TypeDomain, byte(len(host)))
		buffer = append(buffer, host...)
	case ip.Is4():
		raw := ip.As4()
		buffer = append(buffer, TypeIPv4)
		buffer = append(buffer, raw[:]...)
	case ip.Is6():
		raw := ip.As16()
		buffer = append(buffer, TypeIPv6)
		buffer = append(buffer, raw[:]...)
	default:
		return nil, ErrInvalidAddress
	}
	return append(buffer, byte(port>>8), byte(port)), nil
}

// Encode returns the SOCKS5 encode of one destination.
func Encode(ip netip.Addr, host string, port uint16) ([]byte, error) {
	return Append(make([]byte, 0, 1+255+2), ip, host, port)
}
