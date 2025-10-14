def shift_attack(ciphertext, plaintext):
    shift = ord(ciphertext[0]) - ord(plaintext[0])
    decrypted = "".join([chr((ord(c) - shift - 65) % 26 + 65) for c in ciphertext])
    return decrypted

# Test Shift Cipher Attack
ciphertext = "CIW"
plaintext = "yes"
decrypted_text = shift_attack(ciphertext, plaintext)
print(f"Decrypted message: {decrypted_text}")
