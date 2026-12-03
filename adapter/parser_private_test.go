package adapter

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

// TestParsePrivateProtocols drives the real config parser so a node of each new
// type is proven to construct an adapter, not merely to decode its options.
func TestParsePrivateProtocols(t *testing.T) {
	cases := []struct {
		name     string
		mapping  map[string]any
		wantType C.AdapterType
	}{
		{
			name: "onesocks",
			mapping: map[string]any{
				"name": "os-node", "type": "onesocks", "server": "os.example.com", "port": 443,
				"password": "pw", "cipher": "aes-128-ctr", "padding-len": "8-64",
			},
			wantType: C.OneSocks,
		},
		{
			name: "onesocks-long-form",
			mapping: map[string]any{
				"name": "os-node-2", "type": "os", "server": "os.example.com", "port": 443, "password": "pw",
			},
			wantType: C.OneSocks,
		},
		{
			name: "oppa",
			mapping: map[string]any{
				"name": "oppa-node", "type": "oppa", "server": "oppa.example.com", "port": 443,
				"password": "0123456789abcdef0123456789abcdef", "udp": true,
			},
			wantType: C.Oppa,
		},
		{
			name: "heysocks",
			mapping: map[string]any{
				"name": "hs-node", "type": "heysocks", "server": "hs.example.com", "port": 443,
				"password": "seed:aabbcc", "fake-net-tcp": "1603010000",
			},
			wantType: C.Heysocks,
		},
		{
			name: "trojan-fastup",
			mapping: map[string]any{
				"name": "fastup-node", "type": "trojan", "server": "t.example.com", "port": 443,
				"password": "account-password", "mpw": "shared-secret", "skip-cert-verify": true,
			},
			wantType: C.Trojan,
		},
		{
			name: "anytls-lightxtreme",
			mapping: map[string]any{
				"name": "lx-node", "type": "anytls", "server": "lx.example.com", "port": 443,
				"password": "00112233445566778899aabbccddeeff", "private-auth": true, "platform-marker": 3,
			},
			wantType: C.AnyTLS,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			proxy, err := ParseProxy(testCase.mapping)
			if err != nil {
				t.Fatalf("ParseProxy: %v", err)
			}
			if proxy.Type() != testCase.wantType {
				t.Fatalf("type %v want %v", proxy.Type(), testCase.wantType)
			}
			if proxy.Name() != testCase.mapping["name"] {
				t.Fatalf("name %q", proxy.Name())
			}
		})
	}
}

// TestPrivateProtocolRejectsBadConfig makes sure failures stay loud instead of
// producing an adapter that cannot authenticate.
func TestPrivateProtocolRejectsBadConfig(t *testing.T) {
	cases := []map[string]any{
		{"name": "bad-oppa", "type": "oppa", "server": "x", "port": 443, "password": "too-short"},
		{"name": "bad-hs", "type": "heysocks", "server": "x", "port": 443, "password": "no-colon"},
		{"name": "bad-os", "type": "onesocks", "server": "x", "port": 443, "password": "pw", "cipher": "rc4"},
	}
	for _, mapping := range cases {
		if _, err := ParseProxy(mapping); err == nil {
			t.Fatalf("accepted invalid config: %v", mapping["name"])
		}
	}
}
