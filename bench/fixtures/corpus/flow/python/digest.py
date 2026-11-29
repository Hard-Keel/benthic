import hashlib


def password_digest(password, algo):
    return hashlib.new(algo, password.encode())  # expect: MD5


def file_checksum(path, algo):
    return hashlib.new(algo, open(path, "rb").read())
