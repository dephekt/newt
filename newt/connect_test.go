package newt

import (
	"encoding/hex"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestMainTunnelConfigPresharedKey(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	base := WgData{PublicKey: priv.PublicKey().String(), ServerIP: "100.89.128.1"}

	without, err := mainTunnelConfig(priv, base, "192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(without, "preshared_key=") {
		t.Errorf("config without a key sets preshared_key:\n%s", without)
	}

	withKey := base
	withKey.PresharedKey = psk.String()
	with, err := mainTunnelConfig(priv, withKey, "192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(with, "\npreshared_key="+hex.EncodeToString(psk[:])) {
		t.Errorf("config does not end with the hex preshared key:\n%s", with)
	}

	invalid := base
	invalid.PresharedKey = "not-a-key"
	if _, err := mainTunnelConfig(priv, invalid, "192.0.2.1:51820"); err == nil {
		t.Error("invalid preshared key accepted")
	}
}

func TestRedactPresharedKey(t *testing.T) {
	data := map[string]interface{}{"presharedKey": "secret", "tunnelIP": "100.89.128.4"}

	redacted, ok := redactPresharedKey(data).(map[string]interface{})
	if !ok {
		t.Fatal("redacted data is not a map")
	}
	if redacted["presharedKey"] == "secret" {
		t.Error("preshared key not redacted")
	}
	if redacted["tunnelIP"] != "100.89.128.4" {
		t.Error("other fields changed")
	}
	if data["presharedKey"] != "secret" {
		t.Error("input map was modified")
	}

	other := map[string]interface{}{"tunnelIP": "100.89.128.4"}
	if got := redactPresharedKey(other).(map[string]interface{}); got["presharedKey"] != nil {
		t.Error("redaction added a key")
	}
}

func TestApplyWgDataRejectsInvalidPresharedKey(t *testing.T) {
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	var n Newt
	if err := n.applyWgData([]byte(`{"tunnelIP":"100.89.128.4","presharedKey":"not-a-key"}`)); err == nil {
		t.Fatal("invalid preshared key accepted")
	}
	if n.wgData.TunnelIP != "" {
		t.Error("wgData was replaced despite the invalid key")
	}

	if err := n.applyWgData([]byte(`{"tunnelIP":"100.89.128.4","presharedKey":"` + psk.String() + `"}`)); err != nil {
		t.Fatalf("valid preshared key rejected: %v", err)
	}
	if n.wgData.PresharedKey != psk.String() {
		t.Error("preshared key not stored")
	}
}
