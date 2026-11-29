from .digest import password_digest, file_checksum

LEGACY_HASH = "md5"


def store(user, password):
    user.password_hash = password_digest(password, LEGACY_HASH)


def etag(path):
    return file_checksum(path, "md5")
