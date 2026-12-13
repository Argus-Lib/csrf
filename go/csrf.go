// Package arguscsrf — signed double-submit + synchronizer CSRF. Mirrors node.
package arguscsrf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

func SignNonce(secret, nonce string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func randomNonce() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Issue(secret string) string {
	n := randomNonce()
	return n + "." + SignNonce(secret, n)
}

func Verify(cookieToken, submitted, secret string) bool {
	if cookieToken == "" || submitted == "" {
		return false
	}
	dot := strings.Index(cookieToken, ".")
	if dot <= 0 || dot == len(cookieToken)-1 {
		return false
	}
	nonce := cookieToken[:dot]
	sig := cookieToken[dot+1:]
	if !hmac.Equal([]byte(sig), []byte(SignNonce(secret, nonce))) {
		return false
	}
	return hmac.Equal([]byte(cookieToken), []byte(submitted))
}
