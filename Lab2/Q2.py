from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from binascii import hexlify, unhexlify

key = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
data = "Sensitive Information".encode()

cipher = AES.new(key, AES.MODE_ECB)
encrypted = cipher.encrypt(pad(data, AES.block_size))

decipher = AES.new(key, AES.MODE_ECB)
decrypted = unpad(decipher.decrypt(encrypted), AES.block_size)

print("Encrypted:", hexlify(encrypted).decode())
print("Decrypted:", decrypted.decode())
