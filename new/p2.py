Ishanvi
Kaushik < ishi.krish05 @ gmail.com >

0
8: 00(1
hour
ago)

to
me
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def aes_ecb_mode(key, plaintext):
    """
    Demonstrates AES with Electronic Codebook (ECB) mode.
    WARNING: ECB is insecure and should not be used in modern applications.
    It does not use an Initialization Vector (IV).
    """
    print("--- AES with ECB Mode ---")
    # Encryption
    cipher_encrypt = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher_encrypt.encrypt(pad(plaintext, AES.block_size))

    # Decryption
    cipher_decrypt = AES.new(key, AES.MODE_ECB)
    decrypted_text = unpad(cipher_decrypt.decrypt(ciphertext), AES.block_size)

    print(f"Plaintext:      {plaintext.decode()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("ECB Mode successful!\n")


def aes_cbc_mode(key, plaintext):
    """Demonstrates AES with Cipher Block Chaining (CBC) mode."""
    print("--- AES with CBC Mode ---")
    # Encryption
    cipher_encrypt = AES.new(key, AES.MODE_CBC)
    iv = cipher_encrypt.iv  # The IV is generated randomly
    ciphertext = cipher_encrypt.encrypt(pad(plaintext, AES.block_size))

    # Decryption
    # The same IV must be used for decryption
    cipher_decrypt = AES.new(key, AES.MODE_CBC, iv=iv)
    decrypted_text = unpad(cipher_decrypt.decrypt(ciphertext), AES.block_size)

    print(f"Plaintext:      {plaintext.decode()}")
    print(f"IV (hex):         {iv.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("CBC Mode successful!\n")


def aes_cfb_mode(key, plaintext):
    """Demonstrates AES with Cipher Feedback (CFB) mode."""
    print("--- AES with CFB Mode ---")
    # Encryption
    cipher_encrypt = AES.new(key, AES.MODE_CFB)
    iv = cipher_encrypt.iv
    ciphertext = cipher_encrypt.encrypt(plaintext)

    # Decryption
    cipher_decrypt = AES.new(key, AES.MODE_CFB, iv=iv)
    decrypted_text = cipher_decrypt.decrypt(ciphertext)

    print(f"Plaintext:      {plaintext.decode()}")
    print(f"IV (hex):         {iv.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("CFB Mode successful!\n")


def aes_ofb_mode(key, plaintext):
    """Demonstrates AES with Output Feedback (OFB) mode."""
    print("--- AES with OFB Mode ---")
    # Encryption
    cipher_encrypt = AES.new(key, AES.MODE_OFB)
    iv = cipher_encrypt.iv
    ciphertext = cipher_encrypt.encrypt(plaintext)

    # Decryption
    cipher_decrypt = AES.new(key, AES.MODE_OFB, iv=iv)
    decrypted_text = cipher_decrypt.decrypt(ciphertext)

    print(f"Plaintext:      {plaintext.decode()}")
    print(f"IV (hex):         {iv.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("OFB Mode successful!\n")


def aes_ctr_mode(key, plaintext):
    """Demonstrates AES with Counter (CTR) mode."""
    print("--- AES with CTR Mode ---")
    # Encryption
    # CTR uses a 'nonce' (number used once) instead of an IV.
    # The library handles the counter internally.
    cipher_encrypt = AES.new(key, AES.MODE_CTR)
    nonce = cipher_encrypt.nonce
    ciphertext = cipher_encrypt.encrypt(plaintext)

    # Decryption
    # The same nonce must be used for decryption.
    cipher_decrypt = AES.new(key, AES.MODE_CTR, nonce=nonce)
    decrypted_text = cipher_decrypt.decrypt(ciphertext)

    print(f"Plaintext:      {plaintext.decode()}")
    print(f"Nonce (hex):      {nonce.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("CTR Mode successful!\n")


if __name__ == '__main__':
    # Use a 16-byte (128-bit) key for AES-128
    # In a real application, the key would be securely generated and stored.
    aes_key = b'mysecretpassword'

    # The data to be encrypted
    message = b"This is a secret message for all AES modes!"

    print(f"Using {len(aes_key) * 8}-bit AES key: {aes_key}\n")

    # Run demonstrations for all modes
    aes_ecb_mode(aes_key, message)
    aes_cbc_mode(aes_key, message)
    aes_cfb_mode(aes_key, message)
    aes_ofb_mode(aes_key, message)
    aes_ctr_mode(aes_key, message)