package outbound

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/anytls"
	"github.com/metacubex/mihomo/transport/lightxtreme"
	"github.com/metacubex/mihomo/transport/vmess"

	M "github.com/metacubex/sing/common/metadata"
	SN "github.com/metacubex/sing/common/network"
	"github.com/metacubex/sing/common/uot"
)

// privateAuthDialer wraps the sing dialer so every fresh connection gets the
// LightXtreme AUTH block written in place of the first 32 bytes.
type privateAuthDialer struct {
	SN.Dialer
	auth [32]byte
}

func (d *privateAuthDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return lightxtreme.WrapAuth(c, d.auth), nil
}

type AnyTLS struct {
	*Base
	client *anytls.Client
	option *AnyTLSOption
}

type AnyTLSOption struct {
	BasicOption
	Name                     string                 `proxy:"name"`
	Server                   string                 `proxy:"server"`
	Port                     int                    `proxy:"port"`
	Password                 string                 `proxy:"password"`
	PrivateAuth              bool                   `proxy:"private-auth,omitempty"`
	PrivateAuthVendor        bool                   `proxy:"private_auth,omitempty"`
	PlatformMarker           uint8                  `proxy:"platform-marker,omitempty"`
	PlatformMarkerVendor     uint8                  `proxy:"platform_marker,omitempty"`
	Transport                *AnyTLSTransportOption `proxy:"transport,omitempty"`
	ALPN                     []string               `proxy:"alpn,omitempty"`
	SNI                      string                 `proxy:"sni,omitempty"`
	ECHOpts                  ECHOptions             `proxy:"ech-opts,omitempty"`
	ShadowTLSOpts            ShadowTLSOptions       `proxy:"shadow-tls-opts,omitempty"`
	RestlsOpts               RestlsOptions          `proxy:"restls-opts,omitempty"`
	JLSOpts                  JLSOptions             `proxy:"jls-opts,omitempty"`
	ClientFingerprint        string                 `proxy:"client-fingerprint,omitempty"`
	SkipCertVerify           bool                   `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify           string                 `proxy:"name-cert-verify,omitempty"`
	Fingerprint              string                 `proxy:"fingerprint,omitempty"`
	Certificate              string                 `proxy:"certificate,omitempty"`
	PrivateKey               string                 `proxy:"private-key,omitempty"`
	UDP                      bool                   `proxy:"udp,omitempty"`
	ClientMetadata           string                 `proxy:"client-metadata,omitempty"`
	IdleSessionCheckInterval int                    `proxy:"idle-session-check-interval,omitempty"`
	IdleSessionTimeout       int                    `proxy:"idle-session-timeout,omitempty"`
	MinIdleSession           int                    `proxy:"min-idle-session,omitempty"`
	DisableReuse             bool                   `proxy:"disable-reuse,omitempty"`
}

func (t *AnyTLS) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := t.client.CreateProxy(ctx, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		return nil, err
	}
	return NewConn(c, t), nil
}

func (t *AnyTLS) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}

	// create tcp
	c, err := t.client.CreateProxy(ctx, uot.RequestDestination(2))
	if err != nil {
		return nil, err
	}

	// create uot on tcp
	destination := M.SocksaddrFromNet(metadata.UDPAddr())
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(c, uot.Request{Destination: destination})), t), nil
}

// SupportUOT implements C.ProxyAdapter
func (t *AnyTLS) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter
func (t *AnyTLS) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (t *AnyTLS) Close() error {
	return t.client.Close()
}

func NewAnyTLS(option AnyTLSOption) (*AnyTLS, error) {
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &AnyTLS{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.AnyTLS,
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
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	singDialer := proxydialer.NewSingDialer(outbound.dialer)

	tOption := anytls.ClientConfig{
		Password:                 option.Password,
		Server:                   M.ParseSocksaddrHostPort(option.Server, uint16(option.Port)),
		Dialer:                   singDialer,
		ClientMetadata:           option.ClientMetadata,
		IdleSessionCheckInterval: time.Duration(option.IdleSessionCheckInterval) * time.Second,
		IdleSessionTimeout:       time.Duration(option.IdleSessionTimeout) * time.Second,
		MinIdleSession:           option.MinIdleSession,
		DisableReuse:             option.DisableReuse,
	}
	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	shadowTLSConfig, err := option.ShadowTLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	restlsConfig, err := option.RestlsOpts.Parse(option.SNI, option.ClientFingerprint)
	if err != nil {
		return nil, err
	}
	jlsConfig, err := option.JLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	securityModes := make([]string, 0, 3)
	if shadowTLSConfig != nil {
		securityModes = append(securityModes, "ShadowTLS")
	}
	if restlsConfig != nil {
		securityModes = append(securityModes, "Restls")
	}
	if jlsConfig != nil {
		securityModes = append(securityModes, "JLS")
	}
	if len(securityModes) > 1 {
		return nil, errors.New("security modes are mutually exclusive: " + strings.Join(securityModes, ", "))
	}
	tlsConfig := &vmess.TLSConfig{
		Host:              option.SNI,
		SkipCertVerify:    option.SkipCertVerify,
		NameCertVerify:    option.NameCertVerify,
		NextProtos:        option.ALPN,
		FingerPrint:       option.Fingerprint,
		Certificate:       option.Certificate,
		PrivateKey:        option.PrivateKey,
		ClientFingerprint: option.ClientFingerprint,
		ECH:               echConfig,
		ShadowTLS:         shadowTLSConfig,
		Restls:            restlsConfig,
		JLS:               jlsConfig,
	}
	if tlsConfig.Host == "" {
		tlsConfig.Host = option.Server
	}
	tOption.TLSConfig = tlsConfig

	if option.Transport != nil {
		// Vendor carrier nodes put AnyTLS frames inside an XHTTP stream; the
		// carrier terminates TLS, so AnyTLS must not handshake again.
		carrier, carrierErr := newXHTTPCarrier(outbound.dialer, addr, tlsConfig, option.Transport)
		if carrierErr != nil {
			return nil, carrierErr
		}
		tOption.Dialer = &carrierDialer{client: carrier}
		tOption.RawConn = true
	}
	privateAuth := option.PrivateAuth || option.PrivateAuthVendor
	platformMarker := option.PlatformMarker
	if platformMarker == 0 {
		platformMarker = option.PlatformMarkerVendor
	}
	if privateAuth {
		// LightXtreme: the first 32 plaintext bytes are replaced by the private
		// AUTH block; everything after that is stock AnyTLS framing. Wrapping
		// last keeps the replacement inside the carrier stream when one is used.
		tOption.Dialer = &privateAuthDialer{Dialer: tOption.Dialer, auth: lightxtreme.Auth(option.Password, platformMarker)}
	}

	client := anytls.NewClient(context.TODO(), tOption)
	outbound.client = client

	return outbound, nil
}
