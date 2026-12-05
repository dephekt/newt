package newt

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"github.com/fosrl/newt/exitnode"
	"github.com/fosrl/newt/logger"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type kemExchange struct {
	presharedKey wgtypes.Key
	kemKeyID     string
}

// kemCiphertext is sent with newt/wg/register. KemKeyID lets Pangolin drop a ciphertext
// encapsulated against a key the exit node's Gerbil no longer holds.
type kemCiphertext struct {
	ExitNodeID int    `json:"exitNodeId"`
	KemKeyID   string `json:"kemKeyId"`
	Ciphertext string `json:"ciphertext"`
}

func kemKeyID(encapsulationKey []byte) string {
	sum := sha256.Sum256(encapsulationKey)
	return hex.EncodeToString(sum[:16])
}

// encapsulateForExitNodes runs a fresh ML-KEM encapsulation against every exit node that
// offers a key. Pangolin picks the exit node, so Newt prepares a preshared key for each.
func encapsulateForExitNodes(nodes []exitnode.ExitNode) (map[int]kemExchange, []kemCiphertext) {
	exchanges := make(map[int]kemExchange)
	var ciphertexts []kemCiphertext
	for _, node := range nodes {
		if node.KemPublicKey == "" {
			continue
		}
		keyBytes, err := base64.StdEncoding.DecodeString(node.KemPublicKey)
		if err != nil {
			logger.Warn("Ignoring malformed KEM public key for exit node %d: %v", node.ID, err)
			continue
		}
		ek, err := mlkem.NewEncapsulationKey768(keyBytes)
		if err != nil {
			logger.Warn("Ignoring malformed KEM public key for exit node %d: %v", node.ID, err)
			continue
		}
		shared, ciphertext := ek.Encapsulate()
		psk, err := wgtypes.NewKey(shared)
		if err != nil {
			logger.Warn("Unexpected KEM shared key for exit node %d: %v", node.ID, err)
			continue
		}
		keyID := kemKeyID(keyBytes)
		exchanges[node.ID] = kemExchange{presharedKey: psk, kemKeyID: keyID}
		ciphertexts = append(ciphertexts, kemCiphertext{
			ExitNodeID: node.ID,
			KemKeyID:   keyID,
			Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		})
	}
	return exchanges, ciphertexts
}
