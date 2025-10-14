def mod_inverse(a, m=26):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def affine_encrypt(plaintext, a, b):
    ciphertext = ""
    for c in plaintext:
        if c.isalpha():
            num = ord(c.upper()) - 65
            num = (a * num + b) % 26
            ciphertext += chr(num + 65)
        else:
            ciphertext += c
    return ciphertext

def affine_decrypt(ciphertext, a, b):
    inv = mod_inverse(a)
    if inv is None:
        return "Error: Key a has no modular inverse, can't decrypt."
    plaintext = ""
    for c in ciphertext:
        if c.isalpha():
            num = ord(c.upper()) - 65
            num = (inv * (num - b)) % 26
            plaintext += chr(num + 65)
        else:
            plaintext += c
    return plaintext

plaintext = input("Enter the text to encrypt: ")
a = int(input("Enter key a (must be coprime with 26): "))
b = int(input("Enter key b (number): "))

encrypted = affine_encrypt(plaintext, a, b)
decrypted = affine_decrypt(encrypted, a, b)

print("Encrypted:", encrypted)
print("Decrypted:", decrypted)
