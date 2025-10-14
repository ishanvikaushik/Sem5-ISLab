import os
import time
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding


# --- Helper Function to Create Test Files ---
def create_test_file(filename, size_in_mb):
    with open(filename, 'wb') as f:
        f.write(os.urandom(size_in_mb * 1024 * 1024))
    print(f"Created test file: {filename} ({size_in_mb}MB)")


# --- RSA Implementation ---
def generate_rsa_keys():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def rsa_encrypt_file(file_path, public_key):
    # 1. Generate a one-time symmetric key for AES-GCM
    symmetric_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(symmetric_key)

    # 2. Encrypt the symmetric key with the RSA public key
    encrypted_symmetric_key = public_key.encrypt(
        symmetric_key,
        rsa_padding.OAEP(mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # 3. Encrypt the file data with AES-GCM
    with open(file_path, 'rb') as f:
        data = f.read()
    nonce = os.urandom(12)  # GCM nonce
    encrypted_data = aesgcm.encrypt(nonce, data, None)

    # 4. Write to a new file
    encrypted_file_path = file_path + ".rsa_encrypted"
    with open(encrypted_file_path, 'wb') as f:
        f.write(len(encrypted_symmetric_key).to_bytes(2, 'big'))
        f.write(encrypted_symmetric_key)
        f.write(nonce)
        f.write(encrypted_data)
    return encrypted_file_path


def rsa_decrypt_file(encrypted_file_path, private_key):
    with open(encrypted_file_path, 'rb') as f:
        key_len = int.from_bytes(f.read(2), 'big')
        encrypted_symmetric_key = f.read(key_len)
        nonce = f.read(12)
        encrypted_data = f.read()

    # 1. Decrypt the symmetric key with the RSA private key
    symmetric_key = private_key.decrypt(
        encrypted_symmetric_key,
        rsa_padding.OAEP(mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # 2. Decrypt the file data with AES-GCM
    aesgcm = AESGCM(symmetric_key)
    decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

    # 3. Write to a new file
    decrypted_file_path = encrypted_file_path + ".decrypted"
    with open(decrypted_file_path, 'wb') as f:
        f.write(decrypted_data)
    return decrypted_file_path


# --- ECC Implementation ---
def generate_ecc_keys():
    return ec.generate_private_key(ec.SECP256R1())


def ecc_encrypt_file(file_path, peer_public_key):

    # 1. Generate an ephemeral key pair for this encryption session
    ephemeral_private_key = ec.generate_private_key(ec.SECP256R1())

    # 2. Derive a shared key using ECDH
    shared_key = ephemeral_private_key.exchange(ec.ECDH(), peer_public_key)

    # 3. Use HKDF to derive a symmetric key for AES from the shared key
    derived_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'handshake data').derive(shared_key)
    aesgcm = AESGCM(derived_key)

    # 4. Encrypt the file data
    with open(file_path, 'rb') as f:
        data = f.read()
    nonce = os.urandom(12)
    encrypted_data = aesgcm.encrypt(nonce, data, None)

    # 5. Write to file, including the ephemeral public key needed for decryption
    encrypted_file_path = file_path + ".ecc_encrypted"
    ephemeral_public_key_bytes = ephemeral_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(encrypted_file_path, 'wb') as f:
        f.write(len(ephemeral_public_key_bytes).to_bytes(2, 'big'))
        f.write(ephemeral_public_key_bytes)
        f.write(nonce)
        f.write(encrypted_data)
    return encrypted_file_path


def ecc_decrypt_file(encrypted_file_path, private_key):

    with open(encrypted_file_path, 'rb') as f:
        pub_key_len = int.from_bytes(f.read(2), 'big')
        ephemeral_public_key_bytes = f.read(pub_key_len)
        nonce = f.read(12)
        encrypted_data = f.read()

    ephemeral_public_key = serialization.load_pem_public_key(ephemeral_public_key_bytes)

    # 1. Derive the same shared key using our private key and the sender's ephemeral public key
    shared_key = private_key.exchange(ec.ECDH(), ephemeral_public_key)

    # 2. Derive the symmetric key
    derived_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'handshake data').derive(shared_key)
    aesgcm = AESGCM(derived_key)

    # 3. Decrypt the data
    decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

    # 4. Write to a new file
    decrypted_file_path = encrypted_file_path + ".decrypted"
    with open(decrypted_file_path, 'wb') as f:
        f.write(decrypted_data)
    return decrypted_file_path


# --- Main Performance Test ---
def main():
    test_files = ["test_1mb.dat"]
    file_sizes = [1]  # in MB

    # Create test files
    for filename, size in zip(test_files, file_sizes):
        create_test_file(filename, size)

    print("\n--- RSA Performance (2048-bit) ---")
    start = time.time()
    rsa_private_key = generate_rsa_keys()
    rsa_public_key = rsa_private_key.public_key()
    print(f"RSA Key Generation Time: {time.time() - start:.6f} seconds")

    for file in test_files:
        start = time.time()
        rsa_encrypted = rsa_encrypt_file(file, rsa_public_key)
        print(f"RSA Encryption Time ({file}): {time.time() - start:.6f} seconds")

        start = time.time()
        rsa_decrypt_file(rsa_encrypted, rsa_private_key)
        print(f"RSA Decryption Time ({file}): {time.time() - start:.6f} seconds")

    print("\n--- ECC Performance (secp256r1) ---")
    start = time.time()
    ecc_private_key = generate_ecc_keys()
    ecc_public_key = ecc_private_key.public_key()
    print(f"ECC Key Generation Time: {time.time() - start:.6f} seconds")

    for file in test_files:
        start = time.time()
        ecc_encrypted = ecc_encrypt_file(file, ecc_public_key)
        print(f"ECC Encryption Time ({file}): {time.time() - start:.6f} seconds")

        start = time.time()
        ecc_decrypt_file(ecc_encrypted, ecc_private_key)
        print(f"ECC Decryption Time ({file}): {time.time() - start:.6f} seconds")

    # Cleanup created files
    for file in os.listdir("."):
        if file.endswith((".dat", ".rsa_encrypted", ".ecc_encrypted", ".decrypted")):
            os.remove(file)
    print("\nCleaned up test files.")


if __name__ == "__main__":
    main()