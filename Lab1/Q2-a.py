def vigenere_encrypt(plaintext, key):
    key = (key * (len(plaintext) // len(key))) + key[:len(plaintext) % len(key)]  # Repeat key
    ciphertext = ""
    for p, k in zip(plaintext, key):
        if p.isalpha():  # Encrypt only letters
            shift = ord(k.lower()) - ord('a')
            if p.islower():
                ciphertext += chr((ord(p) - ord('a') + shift) % 26 + ord('a'))
            else:
                ciphertext += chr((ord(p) - ord('A') + shift) % 26 + ord('A'))
        else:
            ciphertext += p
    return ciphertext

def vigenere_decrypt(ciphertext, key):
    key = (key * (len(ciphertext) // len(key))) + key[:len(ciphertext) % len(key)]  # Repeat key
    plaintext = ""
    for c, k in zip(ciphertext, key):
        if c.isalpha():  # Decrypt only letters
            shift = ord(k.lower()) - ord('a')
            if c.islower():
                plaintext += chr((ord(c) - ord('a') - shift) % 26 + ord('a'))
            else:
                plaintext += chr((ord(c) - ord('A') - shift) % 26 + ord('A'))
        else:
            plaintext += c
    return plaintext

# Test Vigenère cipher
plaintext = "the house is being sold tonight"
key = "dollars"

ciphertext = vigenere_encrypt(plaintext.replace(" ", ""), key)
print(f"Vigenère Cipher - Encrypted: {ciphertext}")

decrypted_text = vigenere_decrypt(ciphertext, key)
print(f"Vigenère Cipher - Decrypted: {decrypted_text}")
