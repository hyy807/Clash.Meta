package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/privaddr"
	"github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/mihomo/transport/xhttp"
	"github.com/metacubex/mihomo/transport/xstream"
)

// Heysocks is the `type: xhttp` provider outbound in its raw-TCP form: a decoy
// header, an MD5 token, a hex HMAC key and one continuous AES-CTR keystream in
// each direction. Despite the name it does not speak XHTTP and does not use TLS.
type Heysocks struct {
	*Base
	option  *HeysocksOption
	config  xstream.Config
	carrier *xhttp.Client
}

type HeysocksXHTTPOptions struct {
	Host string `proxy:"host,omitempty"`
	Path string `proxy:"path,omitempty"`
	Mode string `proxy:"mode,omitempty"`
}

type HeysocksFakeNet struct {
	TCP string `proxy:"tcp,omitempty"`
	UDP string `proxy:"udp,omitempty"`
}

type HeysocksOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Server     string `proxy:"server"`
	Port       int    `proxy:"port"`
	Password   string `proxy:"password"`
	FakeNetTCP string `proxy:"fake-net-tcp,omitempty"`
	// FakeNet is the vendor spelling (`fake-net: {tcp, udp}`); its tcp value is the
	// same decoy header as fake-net-tcp.
	FakeNet *HeysocksFakeNet `proxy:"fake-net,omitempty"`
	UDP     bool             `proxy:"udp,omitempty"`
	// Network selects the carrier: "xhttp" rides the XStream frames on an HTTP/2
	// request to xhttp-opts.path, anything else uses the raw TCP form.
	Network string `proxy:"network,omitempty"`
	// Servername is the TLS SNI the vendor sends (fake-net style, e.g. apple.com).
	Servername string `proxy:"servername,omitempty"`
	// Cipher and PaddingLen are accepted for schema parity with the vendor.
	Cipher     string                `proxy:"cipher,omitempty"`
	PaddingLen string                `proxy:"padding-len,omitempty"`
	ALPN       []string              `proxy:"alpn,omitempty"`
	XHTTPOpts  *HeysocksXHTTPOptions `proxy:"xhttp-opts,omitempty"`
	// SNI and ClientFingerprint mirror the vendor's TLS fields.
	SNI               string `proxy:"sni,omitempty"`
	ClientFingerprint string `proxy:"client-fingerprint,omitempty"`
}

func fakeTCP(option HeysocksOption) string {
	if option.FakeNet != nil && option.FakeNet.TCP != "" {
		return option.FakeNet.TCP
	}
	return option.FakeNetTCP
}

func NewHeysocks(option HeysocksOption) (*Heysocks, error) {
	seed, extraHex, err := xstream.ParsePassword(option.Password)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Heysocks{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Heysocks,
			ProviderName: option.ProviderName,
			UDP:          false, // UDP framing is not implemented
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
		config: xstream.Config{
			Seed:       seed,
			ExtraHex:   extraHex,
			FakeTCPHex: fakeTCP(option),
		},
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	// The vendor ships these nodes as XStream over an HTTP/2 request: TLS is
	// terminated by the carrier, the XStream header block is the request body and
	// the reply rides the response body. Without xhttp-opts the outbound keeps the
	// legacy raw-TCP form.
	if option.Network == "xhttp" || option.XHTTPOpts != nil {
		sni := option.Servername
		if sni == "" {
			sni = option.SNI
		}
		alpn := option.ALPN
		if len(alpn) == 0 {
			alpn = []string{"h2"}
		}
		tlsConfig := &vmess.TLSConfig{
			Host:              sni,
			SkipCertVerify:    true,
			NextProtos:        alpn,
			ClientFingerprint: option.ClientFingerprint,
		}
		transport := &AnyTLSTransportOption{Type: "xhttp"}
		if option.XHTTPOpts != nil {
			transport.Host = option.XHTTPOpts.Host
			transport.Path = option.XHTTPOpts.Path
			transport.Mode = option.XHTTPOpts.Mode
		}
		if transport.Host == "" {
			transport.Host = sni
		}
		carrier, carryErr := newXHTTPCarrier(outbound.dialer, addr, tlsConfig, transport)
		if carryErr != nil {
			return nil, carryErr
		}
		outbound.carrier = carrier
	}
	return outbound, nil
}

// DialContext implements C.ProxyAdapter
func (o *Heysocks) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	var c net.Conn
	if o.carrier != nil {
		c, err = o.carrier.Dial(ctx)
	} else {
		c, err = o.dialer.DialContext(ctx, "tcp", o.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", o.addr, err)
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	address, err := privaddr.Encode(metadata.DstIP, metadata.Host, metadata.DstPort)
	if err != nil {
		return nil, err
	}
	firstBlock, encryptStream, block, ivOffset, err := xstream.BuildFirstBlock(o.config, address)
	if err != nil {
		return nil, err
	}
	if _, err = c.Write(firstBlock); err != nil {
		return nil, fmt.Errorf("heysocks: write first block: %w", err)
	}
	return NewConn(xstream.NewConn(c, encryptStream, block, ivOffset), o), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (o *Heysocks) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("heysocks: UDP is not implemented")
}

// SupportUDP implements C.ProxyAdapter
func (o *Heysocks) SupportUDP() bool {
	return false
}

// ProxyInfo implements C.ProxyAdapter
func (o *Heysocks) ProxyInfo() C.ProxyInfo {
	info := o.Base.ProxyInfo()
	info.DialerProxy = o.option.DialerProxy
	return info
}

var _ C.ProxyAdapter = (*Heysocks)(nil)
