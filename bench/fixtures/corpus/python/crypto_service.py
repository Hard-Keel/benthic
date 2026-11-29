"""Signing and storage helpers for the billing service."""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519, x25519, dsa, dh
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# RSA keys used to be 1024 bits here; see the migration notes.
KEY_BITS = 3072
CURVE = ec.SECP256R1()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # expect: RSA


def new_ec_key():
    return ec.generate_private_key(CURVE)  # expect: ECC


def new_ed_key():
    return ed25519.Ed25519PrivateKey.generate()  # expect: ECC


def agree(peer_public):
    private = x25519.X25519PrivateKey.generate()  # expect: ECC
    return private.exchange(peer_public)


def legacy_dsa():
    return dsa.generate_private_key(key_size=2048)  # expect: DSA


def legacy_dh():
    params = dh.generate_parameters(generator=2, key_size=2048)  # expect: DH
    return params.generate_private_key()


def sign(key, data):
    return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # expect: RSA


def encrypt_for(public_key, data):
    return public_key.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),  # expect: RSA
    )


def etag(body: bytes) -> str:
    # A weak hash used only as a cache key or ETag protects nothing, so it isn't reported.
    return hashlib.md5(body).hexdigest()


def legacy_password_hash(password: str, salt: bytes) -> str:
    return hashlib.sha1(salt + password.encode()).hexdigest()  # expect: SHA1


def reset_token_digest(token: str) -> str:
    return hashlib.md5(token.encode()).hexdigest()  # expect: MD5


def checksum(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sha3(body: bytes) -> str:
    return hashlib.sha3_256(body).hexdigest()


def mac(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def seal(key: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def old_seal(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # expect: ECB
    return enc.update(block) + enc.finalize()


def ctr_seal(key: bytes, iv: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def describe():
    # Words in strings and messages are not uses of an algorithm.
    print("We no longer use MD5, SHA-1, DES or RC4 anywhere.")
    note = "RSA and ECDSA keys are being replaced by ML-DSA."
    rsa_rotation_days = 90
    md5_column = "content_md5"
    return note, rsa_rotation_days, md5_column


def export(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
