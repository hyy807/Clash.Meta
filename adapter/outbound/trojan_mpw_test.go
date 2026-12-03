package outbound

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

// TestDeriveTrojanPassword pins the FastUP rule: the effective password is
// lower_hex(MD5(UTF8(password + mpw))); standard Trojan hashing still follows.
func TestDeriveTrojanPassword(t *testing.T) {
	if got := DeriveTrojanPassword("account-password", ""); got != "account-password" {
		t.Fatalf("empty mpw changed the password: %q", got)
	}
	sum := md5.Sum([]byte("account-password" + "shared-secret"))
	want := hex.EncodeToString(sum[:])
	if got := DeriveTrojanPassword("account-password", "shared-secret"); got != want {
		t.Fatalf("mpw derive %q want %q", got, want)
	}
}
