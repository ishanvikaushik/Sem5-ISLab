from Crypto.Cipher import DES3
from Crypto.Util.Padding import pad, unpad

key = b"1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF"[:24]
message = b"Classified Text"

cipher = DES3.new(key, DES3.MODE_ECB)
padded_msg = pad(message, DES3.block_size)
encrypted = cipher.encrypt(padded_msg)
decrypted = unpad(cipher.decrypt(encrypted), DES3.block_size)

print("Encrypted:", encrypted.hex())
print("Decrypted:", decrypted.decode())
