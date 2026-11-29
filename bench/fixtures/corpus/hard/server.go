// Written to be hard: parsing, wrappers and x509.
package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"

	"golang.org/x/crypto/ssh"
)

func LoadKey(path string) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKCS1PrivateKey(b) // expect: RSA
}

func Decrypt(k *rsa.PrivateKey, ct []byte) ([]byte, error) {
	return rsa.DecryptOAEP(nil, rand.Reader, k, ct, nil) // expect: RSA
}

func SelfSigned(k *rsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "svc"}, SignatureAlgorithm: x509.SHA256WithRSA} // expect: RSA
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
}

func SSHConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}, // expect: KEX
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, // expect: ECC
	}
}

func Client() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // expect: CONFIG
		CipherSuites:       []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, // expect: TLS-CIPHER
	}
}
