package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/oppa"
	"github.com/metacubex/mihomo/transport/privaddr"
)

// Oppa implements the Oppa / sslhop outbound: TLS, then a raw 32 byte password
// followed by a SOCKS address, plus a separate UDP-over-TLS channel.
type Oppa struct {
	*Base
	option    *OppaOption
	tlsConfig *tls.Config
}

type OppaOption struct {
	BasicOption
	Name           string   `proxy:"name"`
	Server         string   `proxy:"server"`
	Port           int      `proxy:"port"`
	Password       string   `proxy:"password"`
	SNI            string   `proxy:"sni,omitempty"`
	SkipCertVerify bool     `proxy:"skip-cert-verify,omitempty"`
	ALPN           []string `proxy:"alpn,omitempty"`
	UDP            bool     `proxy:"udp,omitempty"`
}

func NewOppa(option OppaOption) (*Oppa, error) {
	if err := oppa.ValidatePassword(option.Password); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Oppa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Oppa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	// Vendor compatible mode: the reference clients send no SNI, no ALPN and
	// accept any certificate. An empty ServerName with InsecureSkipVerify
	// produces exactly that ClientHello.
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}
	if option.SNI != "" {
		tlsConfig.ServerName = option.SNI
	}
	if len(option.ALPN) > 0 {
		tlsConfig.NextProtos = option.ALPN
	}
	if !option.SkipCertVerify {
		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = option.Server
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("oppa: load system certificate pool: %w", err)
		}
		tlsConfig.RootCAs = roots
		tlsConfig.InsecureSkipVerify = false
	}
	outbound.tlsConfig = tlsConfig
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

func (o *Oppa) dialTLS(ctx context.Context) (net.Conn, error) {
	rawConn, err := o.dialer.DialContext(ctx, "tcp", o.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", o.addr, err)
	}
	tlsConn := tls.Client(rawConn, o.tlsConfig)
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("oppa: TLS handshake with %s: %w", o.addr, err)
	}
	return tlsConn, nil
}

// DialContext implements C.ProxyAdapter
func (o *Oppa) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := o.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	address, err := privaddr.Encode(metadata.DstIP, metadata.Host, metadata.DstPort)
	if err != nil {
		return nil, err
	}
	if err = oppa.WriteRequest(c, o.option.Password, oppa.CommandTCP, address); err != nil {
		return nil, fmt.Errorf("oppa: write request: %w", err)
	}
	return NewConn(c, o), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (o *Oppa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = o.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	c, err := o.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	if err = oppa.WriteChannelRequest(c, o.option.Password); err != nil {
		return nil, fmt.Errorf("oppa: write channel request: %w", err)
	}
	channel, err := localChannelAddress(c)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(oppa.NewUDPConn(c, channel), o), nil
}

// SupportUDP implements C.ProxyAdapter
func (o *Oppa) SupportUDP() bool {
	return o.option.UDP
}

// ProxyInfo implements C.ProxyAdapter
func (o *Oppa) ProxyInfo() C.ProxyInfo {
	info := o.Base.ProxyInfo()
	info.DialerProxy = o.option.DialerProxy
	return info
}

// localChannelAddress reports the session socket address carried inside UDP
// frames; the reference implementation takes it from the session, not a constant.
func localChannelAddress(conn net.Conn) ([]byte, error) {
	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || localAddr == nil {
		return nil, errors.New("oppa: no local socket address for the UDP channel")
	}
	addr, ok := netip.AddrFromSlice(localAddr.IP)
	if !ok {
		return nil, errors.New("oppa: unsupported local socket address family")
	}
	return privaddr.Encode(addr.Unmap(), "", uint16(localAddr.Port))
}

var _ C.ProxyAdapter = (*Oppa)(nil)
