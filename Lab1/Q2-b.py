def autokey_encrypt(plaintext, key):
    key = str(key)  # Start key is a number converted to string
    ciphertext = ""
    for i, p in enumerate(plaintext):
        if p.isalpha():
            shift = int(key[i % len(key)])  # Use number from key to shift
            if p.islower():
                ciphertext += chr((ord(p) - ord('a') + shift) % 26 + ord('a'))
            else:
                ciphertext += chr((ord(p) - ord('A') + shift) % 26 + ord('A'))
        else:
            ciphertext += p
    return ciphertext

def autokey_decrypt(ciphertext, key):
    key = str(key)  # Start key is a number converted to string
    plaintext = ""
    for i, c in enumerate(ciphertext):
        if c.isalpha():
            shift = int(key[i % len(key)])  # Use number from key to reverse shift
            if c.islower():
                plaintext += chr((ord(c) - ord('a') - shift) % 26 + ord('a'))
            else:
                plaintext += chr((ord(c) - ord('A') - shift) % 26 + ord('A'))
        else:
            plaintext += c
    return plaintext

# Test Autokey cipher
plaintext = "the house is being sold tonight"
key = 7

ciphertext = autokey_encrypt(plaintext.replace(" ", ""), key)
print(f"Autokey Cipher - Encrypted: {ciphertext}")

decrypted_text = autokey_decrypt(ciphertext, key)
print(f"Autokey Cipher - Decrypted: {decrypted_text}")
