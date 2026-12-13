package arguscsrf

import (
	"encoding/json"
	"os"
	"testing"
)

func TestVectors(t *testing.T) {
	b, _ := os.ReadFile("../spec/vectors/csrf-v1.json")
	var v struct {
		Signatures []struct {
			Secret string `json:"secret"`
			Nonce  string `json:"nonce"`
			Sig    string `json:"sig"`
		} `json:"signatures"`
	}
	json.Unmarshal(b, &v)
	for _, c := range v.Signatures {
		if SignNonce(c.Secret, c.Nonce) != c.Sig {
			t.Errorf("sig mismatch for %s", c.Nonce)
		}
	}
}
