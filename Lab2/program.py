from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from binascii import hexlify, unhexlify


message = b"1111111111111111"
#iv='00000000000000000000000000000000'
iv=None
key_aes_256 = b'2562562562562562'  # exactly 32 bytes

aes_cipher = AES.new(key_aes_256, AES.MODE_ECB)
encrypted_aes = aes_cipher.encrypt(message)
decrypted_aes = unpad(aes_cipher.decrypt(encrypted_aes), AES.block_size)

key_aes_128 = b'12812812812812812812812812812812'
key_aes_192 = b'19219219219219219219219219219219'
aes_cipher_192= AES.new(key_aes_256, AES.MODE_ECB)
aes_cipher_128= AES.new(key_aes_256, AES.MODE_CBC,iv)
encrypted_aes = aes_cipher_128.encrypt(message)



print("Plaintext AES-256:", message)
print("Mode:counter mode")
print("Key-AES-256:", key_aes_256)
print("Encrypted AES-256:", encrypted_aes.hex())
print("Decrypted AES:", decrypted_aes.decode())
print("----")
print("Plaintext AES-192:", message)
print("Mode:CFB")
print("Key-AES-192:", key_aes_192)
print("Encrypted AES-192:", encrypted_aes.hex())
print("Decrypted AES:", decrypted_aes.decode())
print("----")
print("----")
print("Plaintext AES-192:", message)
print("Mode:OFB")
print("Key-AES-192:", key_aes_192)
print("Encrypted AES-192:", encrypted_aes.hex())
print("Decrypted AES:", decrypted_aes.decode())
print("----")
print("Plaintext AES-128:", message)
print("Mode:CBC")
print("Key-AES-128:", key_aes_128)
print("Encrypted AES-128:", encrypted_aes.hex())
print("Decrypted AES:", decrypted_aes.decode())