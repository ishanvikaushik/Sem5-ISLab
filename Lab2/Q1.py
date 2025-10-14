from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

key = b"A1B2C3D4"  # 8-byte key for DES
message = b"Confidential Data"


padded_message = pad(message, 8)

# Create DES cipher in ECB mode
cipher = DES.new(key, DES.MODE_ECB)

# Encrypt
encrypted = cipher.encrypt(padded_message)

# Decrypt
decrypted_padded = cipher.decrypt(encrypted)


decrypted = unpad(decrypted_padded, 8)

print("Encrypted (built-in DES):", encrypted.hex())
print("Decrypted (built-in DES):", decrypted.decode())
