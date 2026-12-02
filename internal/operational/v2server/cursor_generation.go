package v2server

import (
	"crypto/hmac"
	"crypto/sha256"

	"privacy-proxy/internal/disclosuredata"
)

// A fresh activation epoch prevents A → B → A from reviving old cursors.
// A zero epoch preserves the established keys for a conventional startup.
func (g *runtimeGeneration) cursorKey(domain string, key []byte) []byte {
	if g.cursorEpoch == ([32]byte{}) {
		return key
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("ops/v2/activation-cursor/" + domain + "\x00"))
	mac.Write(g.cursorEpoch[:])
	return mac.Sum(nil)
}

func (g *runtimeGeneration) deriveCursorKeys(domain string, keys disclosuredata.Keys) disclosuredata.Keys {
	keys.Active.Bytes = g.cursorKey(domain, keys.Active.Bytes)
	if keys.Previous != nil {
		previous := *keys.Previous
		previous.Bytes = g.cursorKey(domain, previous.Bytes)
		keys.Previous = &previous
	}
	return keys
}
