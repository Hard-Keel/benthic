package dialer

import (
	"crypto/dsa"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
)

func legacyPrinter() *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS11} // expect: TLS-VERSION
}

func museumKiosk() *tls.Config {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionSSL30 // expect: TLS-VERSION
	return cfg
}

func modern() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
}

func legacyParams(params *dsa.Parameters) error {
	return dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160) // expect: DSA
}

func signToken(key, token []byte) []byte {
	mac := hmac.New(md5.New, key) // expect: MD5
	mac.Write(token)
	return mac.Sum(nil)
}

func signReceipt(key, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return mac.Sum(nil)
}
