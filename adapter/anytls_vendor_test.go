package adapter

import (
	"reflect"
	"testing"
)

func TestAnytlsVendorFieldAliases(t *testing.T) {
	proxy, err := ParseProxy(map[string]any{
		"name":               "vendor-node",
		"type":               "anytls",
		"server":             "127.0.0.1",
		"port":               443,
		"password":           "54e4007d78364c8b87f9c128c5e400bc",
		"tls":                true,
		"sni":                "v-thumb.byteimg.com",
		"private_auth":       true,
		"platform_marker":    3,
		"client-fingerprint": "chrome",
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	target := reflect.ValueOf(proxy.Adapter())
	var optionField reflect.Value
	for i := 0; i < 5 && target.IsValid() && target.Kind() == reflect.Ptr; i++ {
		optionField = target.Elem().FieldByName("option")
		if optionField.IsValid() {
			break
		}
		inner := target.Elem().FieldByName("ProxyAdapter")
		if !inner.IsValid() {
			break
		}
		target = reflect.ValueOf(inner.Interface())
	}
	if !optionField.IsValid() || optionField.IsNil() {
		t.Fatalf("no option on %T", proxy.Adapter())
	}
	opt := optionField.Elem()
	if !opt.FieldByName("PrivateAuthVendor").Bool() {
		t.Fatalf("private_auth was not decoded")
	}
	if marker := opt.FieldByName("PlatformMarkerVendor").Uint(); marker != 3 {
		t.Fatalf("platform_marker = %d", marker)
	}
}
