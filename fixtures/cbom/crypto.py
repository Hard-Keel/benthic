from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
key = ec.generate_private_key(ec.SECP384R1())
cipher = Cipher(algorithms.AES(k), modes.GCM(iv))  # AES-256
digest = hashlib.sha384(data)
kem = "ML-KEM-1024"
