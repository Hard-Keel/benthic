package signer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
)

const keyBits = 2048

func NewRSA() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, keyBits) // expect: RSA
}

func NewECDSA() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECC
}

func NewEd() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader) // expect: ECC
}

func NewX25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader) // expect: ECC
}

func Sign(key *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, key, 0, digest) // expect: RSA
}

func Token(claims jwt.MapClaims, key *ecdsa.PrivateKey) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key) // expect: ECC
}

func ETag(b []byte) [16]byte {
	return md5.Sum(b)
}

func HashPassword(password, salt []byte) [20]byte {
	return sha1.Sum(append(salt, password...)) // expect: SHA1
}

func SessionID(secret []byte) [16]byte {
	return md5.Sum(secret) // expect: MD5
}

func Digest(b []byte) [32]byte {
	return sha256.Sum256(b)
}

func Seal(key, nonce, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, data, nil), nil
}

func ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS10, // expect: TLS-VERSION
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // expect: KEX
	}
}

func ModernConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}

// rsaKeyID names the key in logs; it is not a key.
var rsaKeyID = "billing-2026"
