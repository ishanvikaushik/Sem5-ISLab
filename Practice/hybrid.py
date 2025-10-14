from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import os

# ---------------- RSA Key Generation ----------------
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

# ---------------- AES Encryption ----------------
def encrypt_message(message, public_key):
    # Step 1: Generate random AES key
    aes_key = os.urandom(32)  # AES-256

    # Step 2: Encrypt message with AES
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(message.encode()) + encryptor.finalize()

    # Step 3: Encrypt AES key with RSA
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    return encrypted_aes_key, iv, ciphertext

# ---------------- AES Decryption ----------------
def decrypt_message(encrypted_aes_key, iv, ciphertext, private_key):
    # Step 1: Decrypt AES key with RSA private key
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # Step 2: Decrypt ciphertext with AES key
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
    decryptor = cipher.decryptor()
    decrypted_message = decryptor.update(ciphertext) + decryptor.finalize()

    return decrypted_message.decode()

# ---------------- Demo ----------------
msg = "Hello, this is hybrid RSA + AES encryption!"
enc_key, iv, ct = encrypt_message(msg, public_key)
print("Encrypted:", ct)

dec_msg = decrypt_message(enc_key, iv, ct, private_key)
print("Decrypted:", dec_msg)
