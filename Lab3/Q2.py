from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

# --- Step 1: Key Generation ---
private_key = ec.generate_private_key(ec.SECP256R1())
public_key = private_key.public_key()

# For demonstration, get the raw key values
private_key_value = private_key.private_numbers().private_value
public_key_point = public_key.public_numbers()

# --- Step 2: Encryption (using ECIES concept) ---
message = b"Secure Transactions"
print("--- ECC Key Generation ---")
print(f"Curve: {private_key.curve.name}")
print(f"Private Key (integer): {private_key_value}")
print(f"Public Key (x, y point): ({public_key_point.x}, {public_key_point.y})")
print("-" * 30)

# Derive a shared key using ECDH
shared_key = private_key.exchange(ec.ECDH(), public_key)

# Use HKDF to derive a key suitable for symmetric encryption
derived_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b'handshake data',
).derive(shared_key)

iv = os.urandom(12)  # Initialization vector
encryptor = Cipher(algorithms.AES(derived_key), modes.GCM(iv)).encryptor()
ciphertext = encryptor.update(message) + encryptor.finalize()
tag = encryptor.tag  # Authentication tag

decryptor = Cipher(algorithms.AES(derived_key), modes.GCM(iv, tag)).decryptor()
decrypted_message = decryptor.update(ciphertext) + decryptor.finalize()


print("\n--- Encryption & Decryption ---")
print(f"Original Message: {message.decode()}")
print(f"Ciphertext (hex): {ciphertext.hex()}")
print(f"IV (hex): {iv.hex()}")
print(f"Tag (hex): {tag.hex()}")
print(f"Decrypted Message: {decrypted_message.decode()}")
print("-" * 30)
print(f"Verification Successful: {message == decrypted_message}")