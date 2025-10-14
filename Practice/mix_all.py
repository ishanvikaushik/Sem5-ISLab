import numpy as np
from math import gcd

# ------------------------------
# 1. Caesar Cipher
# ------------------------------
def encrypt_caesar(plaintext, shift):
    result = ""
    for char in plaintext:
        if char.isalpha():
            base = 'A' if char.isupper() else 'a'
            result += chr((ord(char) - ord(base) + shift) % 26 + ord(base))
        else:
            result += char
    return result

def decrypt_caesar(ciphertext, shift):
    return encrypt_caesar(ciphertext, -shift)


# ------------------------------
# 2. Multiplicative Cipher
# ------------------------------
def mod_inverse(a, m):
    for i in range(1, m):
        if (a * i) % m == 1:
            return i
    return None

def encrypt_multiplicative(plaintext, key):
    result = ""
    for char in plaintext:
        if char.isalpha():
            base = 'A' if char.isupper() else 'a'
            result += chr(((ord(char) - ord(base)) * key) % 26 + ord(base))
        else:
            result += char
    return result

def decrypt_multiplicative(ciphertext, key):
    inv = mod_inverse(key, 26)
    return encrypt_multiplicative(ciphertext, inv)


# ------------------------------
# 3. Affine Cipher
# ------------------------------
def encrypt_affine(plaintext, a, b):
    result = ""
    for char in plaintext:
        if char.isalpha():
            base = 'A' if char.isupper() else 'a'
            result += chr(((a * (ord(char) - ord(base)) + b) % 26) + ord(base))
        else:
            result += char
    return result

def decrypt_affine(ciphertext, a, b):
    a_inv = mod_inverse(a, 26)
    result = ""
    for char in ciphertext:
        if char.isalpha():
            base = 'A' if char.isupper() else 'a'
            result += chr(((a_inv * ((ord(char) - ord(base)) - b)) % 26) + ord(base))
        else:
            result += char
    return result


# ------------------------------
# 4. Vigenère Cipher
# ------------------------------
def encrypt_vigenere(plaintext, key):
    result = ""
    key = key.lower()
    k = 0
    for char in plaintext:
        if char.isalpha():
            shift = ord(key[k % len(key)]) - ord('a')
            base = 'A' if char.isupper() else 'a'
            result += chr((ord(char) - ord(base) + shift) % 26 + ord(base))
            k += 1
        else:
            result += char
    return result

def decrypt_vigenere(ciphertext, key):
    result = ""
    key = key.lower()
    k = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key[k % len(key)]) - ord('a')
            base = 'A' if char.isupper() else 'a'
            result += chr((ord(char) - ord(base) - shift) % 26 + ord(base))
            k += 1
        else:
            result += char
    return result


# ------------------------------
# 5. Autokey Cipher
# ------------------------------
def encrypt_autokey(plaintext, key):
    result = ""
    key_stream = key + plaintext
    k = 0
    for char in plaintext:
        if char.isalpha():
            shift = ord(key_stream[k].lower()) - ord('a')
            base = 'A' if char.isupper() else 'a'
            result += chr((ord(char) - ord(base) + shift) % 26 + ord(base))
            k += 1
        else:
            result += char
    return result

def decrypt_autokey(ciphertext, key):
    result = ""
    key_stream = key
    k = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key_stream[k].lower()) - ord('a')
            base = 'A' if char.isupper() else 'a'
            plain_char = chr((ord(char) - ord(base) - shift) % 26 + ord(base))
            result += plain_char
            key_stream += plain_char
            k += 1
        else:
            result += char
    return result


# ------------------------------
# 6. Playfair Cipher
# ------------------------------
def generate_playfair_matrix(key):
    key = "".join(dict.fromkeys(key.lower().replace("j", "i")))  # remove duplicates, replace j with i
    alphabet = "abcdefghiklmnopqrstuvwxyz"
    matrix = key + "".join([c for c in alphabet if c not in key])
    return [list(matrix[i:i+5]) for i in range(0, 25, 5)]

def playfair_process(text):
    text = text.lower().replace("j", "i")
    result = ""
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else 'x'
        if a == b:
            result += a + 'x'
            i += 1
        else:
            result += a + b
            i += 2
    if len(result) % 2 != 0:
        result += 'x'
    return result

def find_position(matrix, char):
    for i, row in enumerate(matrix):
        for j, c in enumerate(row):
            if c == char:
                return i, j
    return None

def encrypt_playfair(plaintext, key):
    matrix = generate_playfair_matrix(key)
    plaintext = playfair_process(plaintext)
    result = ""
    for i in range(0, len(plaintext), 2):
        a, b = plaintext[i], plaintext[i+1]
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:
            result += matrix[r1][(c1+1)%5] + matrix[r2][(c2+1)%5]
        elif c1 == c2:
            result += matrix[(r1+1)%5][c1] + matrix[(r2+1)%5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result

def decrypt_playfair(ciphertext, key):
    matrix = generate_playfair_matrix(key)
    result = ""
    for i in range(0, len(ciphertext), 2):
        a, b = ciphertext[i], ciphertext[i+1]
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:
            result += matrix[r1][(c1-1)%5] + matrix[r2][(c2-1)%5]
        elif c1 == c2:
            result += matrix[(r1-1)%5][c1] + matrix[(r2-1)%5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result


# ------------------------------
# 7. Hill Cipher
# ------------------------------
def text_to_numbers(text):
    return [ord(c) - ord('a') for c in text.lower() if c.isalpha()]

def numbers_to_text(nums):
    return ''.join([chr(n % 26 + ord('a')) for n in nums])

def encrypt_hill(plaintext, key_matrix):
    n = len(key_matrix)
    plaintext = plaintext.lower().replace(" ", "")
    if len(plaintext) % n != 0:
        plaintext += 'x' * (n - len(plaintext) % n)
    nums = text_to_numbers(plaintext)
    result = []
    for i in range(0, len(nums), n):
        block = np.array(nums[i:i+n])
        cipher_block = np.dot(key_matrix, block) % 26
        result.extend(cipher_block)
    return numbers_to_text(result)

def decrypt_hill(ciphertext, key_matrix):
    det = int(round(np.linalg.det(key_matrix)))
    det_inv = mod_inverse(det % 26, 26)
    matrix_mod_inv = (det_inv * np.round(det * np.linalg.inv(key_matrix)).astype(int)) % 26
    nums = text_to_numbers(ciphertext)
    n = len(key_matrix)
    result = []
    for i in range(0, len(nums), n):
        block = np.array(nums[i:i+n])
        plain_block = np.dot(matrix_mod_inv, block) % 26
        result.extend(plain_block)
    return numbers_to_text(result)


# ------------------------------
# 8. One-Time Pad
# ------------------------------
import random

def generate_otp_key(length):
    return ''.join([chr(random.randint(65, 90)) for _ in range(length)])

def encrypt_otp(plaintext, key):
    return ''.join([chr(((ord(p) - 65) ^ (ord(k) - 65)) + 65) for p, k in zip(plaintext.upper(), key.upper())])

def decrypt_otp(ciphertext, key):
    return ''.join([chr(((ord(c) - 65) ^ (ord(k) - 65)) + 65) for c, k in zip(ciphertext.upper(), key.upper())])

# Example usage
msg = "HELLO WORLD"

# Encrypt with Caesar then Vigenere
step1 = encrypt_caesar(msg, 3)
final = encrypt_vigenere(step1, "key")

print("Encrypted:", final)

# Decrypt (reverse order)
step2 = decrypt_vigenere(final, "key")
original = decrypt_caesar(step2, 3)

print("Decrypted:", original)