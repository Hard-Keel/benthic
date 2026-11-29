# Written to be hard: other libraries, aliases, indirection, and look-alike words.
from Crypto.PublicKey import RSA as PyRSA
from Crypto.Cipher import DES3, ARC4, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import jwt
import paramiko
from OpenSSL import crypto as ossl

ALGORITHMS = {"default": "ES256", "legacy": "RS256"}  # expect: ECC, RSA


def pycryptodome_key():
    return PyRSA.generate(2048)  # expect: RSA


def wrap(key, data):
    return PKCS1_OAEP.new(key).encrypt(data)  # expect: RSA


def sign(key, data):
    return pkcs1_15.new(key).sign(SHA256.new(data))  # expect: RSA


def triple_des(key, data):
    return DES3.new(key, DES3.MODE_CBC).encrypt(data)  # expect: DES


def rc4(key, data):
    return ARC4.new(key).encrypt(data)  # expect: RC4


def token(claims, key):
    return jwt.encode(claims, key, algorithm=ALGORITHMS["legacy"])


def ssh_key():
    return paramiko.RSAKey.generate(3072)  # expect: RSA


def openssl_key():
    k = ossl.PKey()
    k.generate_key(ossl.TYPE_RSA, 2048)  # expect: RSA
    return k


# Look-alikes that are not encryption at all.
ecb_rate = fetch_rate("ECB")  # European Central Bank
release = "v2.1-rc4"
des_moines_office = "Des Moines, IA"
md5sum_tool = "/usr/bin/md5sum"
rsa_conference_booth = 42
