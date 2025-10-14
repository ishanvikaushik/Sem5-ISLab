from Crypto.Cipher import DES, AES
from Crypto.Util.Padding import pad, unpad
import time

message = b"Performance Testing of Encryption Algorithms"
key_des = b'8bytekey'  # DES key must be 8 bytes
key_aes = b'0123456789ABCDEF0123456789ABCDEF'  # exactly 32 bytes
  # AES-256 key must be 32 bytes

data_des = pad(message, DES.block_size)
data_aes = pad(message, AES.block_size)

des_cipher = DES.new(key_des, DES.MODE_ECB)
aes_cipher = AES.new(key_aes, AES.MODE_ECB)

start = time.time()
encrypted_des = des_cipher.encrypt(data_des)
end = time.time()
des_enc_time = end - start

start = time.time()
decrypted_des = unpad(des_cipher.decrypt(encrypted_des), DES.block_size)
end = time.time()
des_dec_time = end - start

start = time.time()
encrypted_aes = aes_cipher.encrypt(data_aes)
end = time.time()
aes_enc_time = end - start

start = time.time()
decrypted_aes = unpad(aes_cipher.decrypt(encrypted_aes), AES.block_size)
end = time.time()
aes_dec_time = end - start

print("DES Encryption Time:", des_enc_time)
print("DES Decryption Time:", des_dec_time)
print("AES-256 Encryption Time:", aes_enc_time)
print("AES-256 Decryption Time:", aes_dec_time)
print("Decrypted DES:", decrypted_des.decode())
print("Decrypted AES:", decrypted_aes.decode())
