import hmac
import hashlib
import ssl

from Crypto.Hash import MD5, SHA1, SHA256
from OpenSSL import SSL


def legacy_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: TLS-VERSION
    ctx.set_ciphers("RC4-SHA:DES-CBC3-SHA:AES128-SHA")  # expect: TLS-CIPHER
    return ctx


def printer_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # expect: TLS-VERSION
    ctx.check_hostname = False  # expect: CONFIG
    return ctx


def old_openssl():
    return SSL.Context(SSL.TLSv1_METHOD)  # expect: TLS-VERSION


def modern_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    ctx.set_ciphers("ECDHE+AESGCM:!aNULL:!MD5")
    return ctx


def describe(ctx):
    if ctx.protocol == ssl.PROTOCOL_TLSv1:
        return "legacy"
    return "TLSv1.2 or later"


def password_digest(password):
    return MD5.new(password).hexdigest()  # expect: MD5


def sign_token(token, key):
    return hmac.new(key, token, hashlib.md5).hexdigest()  # expect: MD5


def session_fingerprint(session_id):
    return SHA1.new(session_id).hexdigest()  # expect: SHA1


def receipt_digest(body):
    return SHA256.new(body).hexdigest()
