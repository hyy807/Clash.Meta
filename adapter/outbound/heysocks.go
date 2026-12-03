package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/privaddr"
	"github.com/metacubex/mihomo/transport/xstream"
)

// Heysocks is the `type: xhttp` provider outbound in its raw-TCP form: a decoy
// header, an MD5 token, a hex HMAC key and one continuous AES-CTR keystream in
// each direction. Despite the name it does not speak XHTTP and does not use TLS.
type Heysocks struct {
	*Base
	option *HeysocksOption
	config xstream.Config
}

type HeysocksOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	Password string `proxy:"password"`
	// FakeNetTCP is the decoy TCP header, hex encoded (fake-net.tcp).
	FakeNetTCP string `proxy:"fake-net-tcp,omitempty"`
	UDP        bool   `proxy:"udp,omitempty"`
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
			FakeTCPHex: option.FakeNetTCP,
		},
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

// DialContext implements C.ProxyAdapter
func (o *Heysocks) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := o.dialer.DialContext(ctx, "tcp", o.addr)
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
