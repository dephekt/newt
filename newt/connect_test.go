package newt

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fosrl/newt/exitnode"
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
	data := WgData{PublicKey: priv.PublicKey().String(), ServerIP: "100.89.128.1"}

	if got := mainTunnelConfig(priv, data, "192.0.2.1:51820", nil); strings.Contains(got, "preshared_key=") {
		t.Errorf("config without a key sets preshared_key:\n%s", got)
	}
	if got := mainTunnelConfig(priv, data, "192.0.2.1:51820", &psk); !strings.HasSuffix(got, "\npreshared_key="+hex.EncodeToString(psk[:])) {
		t.Errorf("config does not end with the hex preshared key:\n%s", got)
	}
}

func TestEncapsulateForExitNodes(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	nodes := []exitnode.ExitNode{
		{ID: 1, KemPublicKey: base64.StdEncoding.EncodeToString(ekBytes)},
		{ID: 2},
		{ID: 3, KemPublicKey: "not-a-key"},
	}

	exchanges, ciphertexts := encapsulateForExitNodes(nodes)

	if len(exchanges) != 1 || len(ciphertexts) != 1 {
		t.Fatalf("got %d exchanges and %d ciphertexts, want 1 each", len(exchanges), len(ciphertexts))
	}
	ct := ciphertexts[0]
	if ct.ExitNodeID != 1 || ct.KemKeyID != kemKeyID(ekBytes) || exchanges[1].kemKeyID != ct.KemKeyID {
		t.Fatalf("unexpected ciphertext entry %+v", ct)
	}
	raw, err := base64.StdEncoding.DecodeString(ct.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := dk.Decapsulate(raw)
	if err != nil {
		t.Fatal(err)
	}
	psk := exchanges[1].presharedKey
	if !bytes.Equal(psk[:], shared) {
		t.Fatal("Newt's preshared key does not match what Gerbil decapsulates")
	}

	again, _ := encapsulateForExitNodes(nodes)
	if again[1].presharedKey == psk {
		t.Error("a new exchange reused the previous preshared key")
	}
}

func TestKemPresharedKey(t *testing.T) {
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := &Newt{kemExchanges: map[int]kemExchange{1: {presharedKey: psk}}}

	n.wgData = WgData{ExitNodeId: 1}
	if n.kemPresharedKey() != nil {
		t.Error("key used without kemPresharedKey")
	}
	n.wgData = WgData{ExitNodeId: 1, KemPresharedKey: true}
	if got := n.kemPresharedKey(); got == nil || *got != psk {
		t.Error("key for the chosen exit node not used")
	}
	n.wgData = WgData{ExitNodeId: 2, KemPresharedKey: true}
	if n.kemPresharedKey() != nil {
		t.Error("key returned for an exit node without an exchange")
	}
}

func TestTunnelKemKeyID(t *testing.T) {
	n := &Newt{kemExchanges: map[int]kemExchange{1: {kemKeyID: "abc"}}}

	n.wgData = WgData{ExitNodeId: 1, KemPresharedKey: true}
	if got := n.tunnelKemKeyID(); got != "" {
		t.Errorf("reported %q before the tunnel was up", got)
	}
	n.connected = true
	if got := n.tunnelKemKeyID(); got != "abc" {
		t.Errorf("got %q, want the key ID of the chosen exit node", got)
	}
	n.wgData = WgData{ExitNodeId: 1}
	if got := n.tunnelKemKeyID(); got != "" {
		t.Errorf("reported %q for a tunnel without a preshared key", got)
	}
}
