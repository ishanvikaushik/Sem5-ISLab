Ishanvi
Kaushik < ishi.krish05 @ gmail.com >

Attachments08: 22(1
hour
ago)

to
me
# Navigate to your project folder
cd / path / to / your / project

# Create the virtual environment
python3 - m
venv
my_crypto_venv

# Activate it
source
my_crypto_venv / bin / activate

# Install the necessary packages
pip
install
pycryptodome
cryptography

"""
# Navigate to your project folder
cd /path/to/your/project

# Create the virtual environment
python3 -m venv my_crypto_venv

# Activate it
source my_crypto_venv/bin/activate

# Install the necessary packages
pip install pycryptodome cryptography
"""
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def prepare_key_from_hex(key_hex_string: str, expected_bytes_length: int) -> bytes:
    """
    Converts a hexadecimal string to a bytes object and validates its length.

    Args:
        key_hex_string: The key represented as a string of hex characters.
        expected_bytes_length: The required length of the key in bytes (16, 24, or 32).

    Returns:
        The key as a bytes object.

    Raises:
        ValueError: If the resulting key has an incorrect length.
    """
    key_bytes = bytes.fromhex(key_hex_string)
    if len(key_bytes) != expected_bytes_length:
        raise ValueError(
            f"Invalid key length. Expected {expected_bytes_length} bytes "
            f"(for a {len(key_hex_string)}-char hex string), but got {len(key_bytes)} bytes."
        )
    return key_bytes


def demo_aes_128_cbc(key, plaintext, iv):
    """Demonstrates AES-128 with CBC mode."""
    print("--- AES-128 with CBC Mode ---")
    cipher_encrypt = AES.new(key, AES.MODE_CBC, iv=iv)
    ciphertext = cipher_encrypt.encrypt(pad(plaintext, AES.block_size))
    cipher_decrypt = AES.new(key, AES.MODE_CBC, iv=iv)
    decrypted_text = unpad(cipher_decrypt.decrypt(ciphertext), AES.block_size)

    print(f"Key (128-bit):    {key.hex()}")
    print(f"IV:               {iv.hex()}")
    print(f"Plaintext:        {plaintext.decode()}")
    print(f"Ciphertext (hex):   {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("AES-128 CBC successful!\n")


def demo_aes_192_cfb(key, plaintext, iv):
    """Demonstrates AES-192 with CFB mode."""
    print("--- AES-192 with CFB Mode ---")
    cipher_encrypt = AES.new(key, AES.MODE_CFB, iv=iv)
    ciphertext = cipher_encrypt.encrypt(plaintext)
    cipher_decrypt = AES.new(key, AES.MODE_CFB, iv=iv)
    decrypted_text = cipher_decrypt.decrypt(ciphertext)

    print(f"Key (192-bit):    {key.hex()}")
    print(f"IV:               {iv.hex()}")
    print(f"Plaintext:        {plaintext.decode()}")
    print(f"Ciphertext (hex):   {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("AES-192 CFB successful!\n")


def demo_aes_256_ctr(key, plaintext, nonce):
    """Demonstrates AES-256 with CTR mode."""
    print("--- AES-256 with CTR Mode ---")
    cipher_encrypt = AES.new(key, AES.MODE_CTR, nonce=nonce)
    ciphertext = cipher_encrypt.encrypt(plaintext)
    cipher_decrypt = AES.new(key, AES.MODE_CTR, nonce=nonce)
    decrypted_text = cipher_decrypt.decrypt(ciphertext)

    print(f"Key (256-bit):    {key.hex()}")
    print(f"Nonce (8-byte):   {nonce.hex()}")
    print(f"Plaintext:        {plaintext.decode()}")
    print(f"Ciphertext (hex):   {ciphertext.hex()}")
    print(f"Decrypted text:   {decrypted_text.decode()}")
    assert plaintext == decrypted_text
    print("AES-256 CTR successful!\n")


if __name__ == '__main__':
    # Define plaintext and IV/Nonce
    plaintext_16_bytes = b'Sixteen byte msg'
    iv_16_bytes = b'\x01' * 16
    nonce_8_bytes = b'\x01' * 8

    # Define keys as hexadecimal strings (32, 48, and 64 hex chars respectively)
    key_hex_128 = "00112233445566778899aabbccddeeff"
    key_hex_192 = "00112233445566778899aabbccddeeff0011223344556677"
    key_hex_256 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

    try:
        # Use the helper function to prepare keys
        key_128 = prepare_key_from_hex(key_hex_128, 16)
        key_192 = prepare_key_from_hex(key_hex_192, 24)
        key_256 = prepare_key_from_hex(key_hex_256, 32)

        # Run the demonstrations with the prepared keys
        demo_aes_128_cbc(key_128, plaintext_16_bytes, iv_16_bytes)
        demo_aes_192_cfb(key_192, plaintext_16_bytes, iv_16_bytes)
        demo_aes_256_ctr(key_256, plaintext_16_bytes, nonce=nonce_8_bytes)

    except ValueError as e:
        print(f"Error: {e}")