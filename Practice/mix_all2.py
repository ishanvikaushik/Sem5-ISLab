from Crypto.Cipher import DES, AES, Blowfish, ARC4, ChaCha20, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# ---------- DES ----------
def des_encrypt_decrypt(message, key=b"A1B2C3D4"):
    cipher = DES.new(key, DES.MODE_ECB)
    if isinstance(message, str):
        message_bytes = message.encode()
    else:
        message_bytes = message
    padded = pad(message_bytes, 8)
    encrypted = cipher.encrypt(padded)
    decrypted = unpad(cipher.decrypt(encrypted), 8)
    try:
        decrypted_str = decrypted.decode()
    except Exception:
        decrypted_str = decrypted
    return encrypted, decrypted_str

# ---------- AES ----------
def aes_encrypt_decrypt(message, key=None):
    key = key or get_random_bytes(16)  # 128-bit
    cipher = AES.new(key, AES.MODE_ECB)
    padded = pad(message.encode(), AES.block_size)
    encrypted = cipher.encrypt(padded)
    decrypted = unpad(cipher.decrypt(encrypted), AES.block_size)
    return encrypted, decrypted.decode()

# ---------- Blowfish ----------
def blowfish_encrypt_decrypt(message, key=b"secretkey"):
    cipher = Blowfish.new(key, Blowfish.MODE_ECB)
    padded = pad(message.encode(), Blowfish.block_size)
    encrypted = cipher.encrypt(padded)
    decrypted = unpad(cipher.decrypt(encrypted), Blowfish.block_size)
    return encrypted, decrypted.decode()

# ---------- RC4 (ARC4) ----------
def rc4_encrypt_decrypt(message, key=b"secretkey"):
    cipher = ARC4.new(key)
    encrypted = cipher.encrypt(message.encode())
    cipher2 = ARC4.new(key)
    decrypted = cipher2.decrypt(encrypted).decode()
    return encrypted, decrypted

# ---------- ChaCha20 ----------
def chacha20_encrypt_decrypt(message, key=None):
    key = key or get_random_bytes(32)
    cipher = ChaCha20.new(key=key)
    nonce = cipher.nonce
    encrypted = cipher.encrypt(message.encode())
    cipher2 = ChaCha20.new(key=key, nonce=nonce)
    decrypted = cipher2.decrypt(encrypted).decode()
    return encrypted, decrypted

# ---------- RSA ----------
def rsa_encrypt_decrypt(message):
    key = RSA.generate(2048)
    public_key = key.publickey()
    cipher = PKCS1_OAEP.new(public_key)
    encrypted = cipher.encrypt(message.encode())
    cipher2 = PKCS1_OAEP.new(key)
    decrypted = cipher2.decrypt(encrypted).decode()
    return encrypted, decrypted

# ---------------- Caesar Cipher ----------------
def caesar_encrypt(plaintext, shift):
    result = ""
    for char in plaintext:
        if char.isalpha():
            shift_base = 65 if char.isupper() else 97
            result += chr((ord(char) - shift_base + shift) % 26 + shift_base)
        else:
            result += char
    return result

def caesar_decrypt(ciphertext, shift):
    return caesar_encrypt(ciphertext, -shift)


# ---------------- Multiplicative Cipher ----------------
def multiplicative_encrypt(plaintext, key):
    result = ""
    for char in plaintext.upper():
        if char.isalpha():
            result += chr(((ord(char) - 65) * key) % 26 + 65)
        else:
            result += char
    return result

def multiplicative_decrypt(ciphertext, key):
    # find modular inverse of key mod 26
    for i in range(1, 26):
        if (key * i) % 26 == 1:
            inverse = i
            break
    result = ""
    for char in ciphertext.upper():
        if char.isalpha():
            result += chr(((ord(char) - 65) * inverse) % 26 + 65)
        else:
            result += char
    return result


# ---------------- Affine Cipher ----------------
def affine_encrypt(plaintext, a, b):
    result = ""
    for char in plaintext.upper():
        if char.isalpha():
            result += chr(((a * (ord(char) - 65) + b) % 26) + 65)
        else:
            result += char
    return result

def affine_decrypt(ciphertext, a, b):
    # modular inverse of a mod 26
    for i in range(1, 26):
        if (a * i) % 26 == 1:
            inverse = i
            break
    result = ""
    for char in ciphertext.upper():
        if char.isalpha():
            result += chr(((inverse * ((ord(char) - 65) - b)) % 26) + 65)
        else:
            result += char
    return result


# ---------------- Vigenere Cipher ----------------
def vigenere_encrypt(plaintext, key):
    result = ""
    key = key.upper()
    klen = len(key)
    for i, char in enumerate(plaintext.upper()):
        if char.isalpha():
            result += chr(((ord(char) - 65) + (ord(key[i % klen]) - 65)) % 26 + 65)
        else:
            result += char
    return result

def vigenere_decrypt(ciphertext, key):
    result = ""
    key = key.upper()
    klen = len(key)
    for i, char in enumerate(ciphertext.upper()):
        if char.isalpha():
            result += chr(((ord(char) - 65) - (ord(key[i % klen]) - 65)) % 26 + 65)
        else:
            result += char
    return result


# ---------------- Autokey Cipher ----------------
def autokey_encrypt(plaintext, key):
    result = ""
    key_stream = key
    key_index = 0
    for char in plaintext:
        if char.isalpha():
            shift = ord(key_stream[key_index].upper()) - 65
            enc_char = chr(((ord(char.upper()) - 65) + shift) % 26 + 65)
            # preserve original case
            if char.islower():
                enc_char = enc_char.lower()
            result += enc_char
            key_stream += char
            key_index += 1
        else:
            result += char
    return result

def autokey_decrypt(ciphertext, key):
    plaintext = ""
    key_stream = key
    key_index = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key_stream[key_index].upper()) - 65
            plain_char = chr(((ord(char.upper()) - 65) - shift) % 26 + 65)
            if char.islower():
                plain_char = plain_char.lower()
            plaintext += plain_char
            key_stream += plain_char
            key_index += 1
        else:
            plaintext += char
    return plaintext


# ---------------- Hill Cipher ----------------
import numpy as np

def hill_encrypt(plaintext, key_matrix):
    n = len(key_matrix)
    plaintext = plaintext.upper().replace(" ", "")
    while len(plaintext) % n != 0:
        plaintext += "X"

    result = ""
    for i in range(0, len(plaintext), n):
        block = [ord(c) - 65 for c in plaintext[i:i+n]]
        encrypted_block = np.dot(key_matrix, block) % 26
        result += ''.join(chr(num + 65) for num in encrypted_block)
    return result

def hill_decrypt(ciphertext, key_matrix):
    n = len(key_matrix)
    det = int(round(np.linalg.det(key_matrix)))
    det_inv = pow(det, -1, 26)  # modular inverse
    key_inv = det_inv * np.round(det * np.linalg.inv(key_matrix)).astype(int) % 26

    result = ""
    for i in range(0, len(ciphertext), n):
        block = [ord(c) - 65 for c in ciphertext[i:i+n]]
        decrypted_block = np.dot(key_inv, block) % 26
        result += ''.join(chr(num + 65) for num in decrypted_block)
    return result


# ---------------- Playfair Cipher ----------------
def generate_playfair_matrix(key):
    key = key.upper().replace("J", "I")
    matrix = []
    for c in key:
        if c not in matrix and c.isalpha():
            matrix.append(c)
    for c in "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if c not in matrix:
            matrix.append(c)
    return [matrix[i:i+5] for i in range(0, 25, 5)]

def playfair_encrypt(plaintext, key):
    matrix = generate_playfair_matrix(key)
    plaintext = plaintext.upper().replace("J", "I").replace(" ", "")
    pairs = []
    i = 0
    while i < len(plaintext):
        a = plaintext[i]
        b = plaintext[i+1] if i+1 < len(plaintext) else "X"
        if a == b:
            b = "X"
            i += 1
        else:
            i += 2
        pairs.append((a, b))
    result = ""
    for a, b in pairs:
        row1, col1 = [(r, c.index(a)) for r, c in enumerate(matrix) if a in c][0]
        row2, col2 = [(r, c.index(b)) for r, c in enumerate(matrix) if b in c][0]
        if row1 == row2:
            result += matrix[row1][(col1+1)%5] + matrix[row2][(col2+1)%5]
        elif col1 == col2:
            result += matrix[(row1+1)%5][col1] + matrix[(row2+1)%5][col2]
        else:
            result += matrix[row1][col2] + matrix[row2][col1]
    return result

def playfair_decrypt(ciphertext, key):
    matrix = generate_playfair_matrix(key)
    result = ""
    for i in range(0, len(ciphertext), 2):
        a, b = ciphertext[i], ciphertext[i+1]
        row1, col1 = [(r, c.index(a)) for r, c in enumerate(matrix) if a in c][0]
        row2, col2 = [(r, c.index(b)) for r, c in enumerate(matrix) if b in c][0]
        if row1 == row2:
            result += matrix[row1][(col1-1)%5] + matrix[row2][(col2-1)%5]
        elif col1 == col2:
            result += matrix[(row1-1)%5][col1] + matrix[(row2-1)%5][col2]
        else:
            result += matrix[row1][col2] + matrix[row2][col1]
    return result

# ---------------- Rail Fence (Railroad) Cipher ----------------
def railfence_encrypt(plaintext, rails):
    rail = [["\n" for i in range(len(plaintext))] for j in range(rails)]
    dir_down = False
    row, col = 0, 0

    for char in plaintext:
        rail[row][col] = char
        col += 1

        if row == 0 or row == rails - 1:
            dir_down = not dir_down
        row += 1 if dir_down else -1

    result = []
    for r in rail:
        for c in r:
            if c != "\n":
                result.append(c)
    return "".join(result)

def railfence_decrypt(ciphertext, rails):
    rail = [["\n" for i in range(len(ciphertext))] for j in range(rails)]
    dir_down = None
    row, col = 0, 0

    # mark the places
    for i in range(len(ciphertext)):
        if row == 0:
            dir_down = True
        if row == rails - 1:
            dir_down = False
        rail[row][col] = "*"
        col += 1
        row += 1 if dir_down else -1

    # fill ciphertext
    index = 0
    for i in range(rails):
        for j in range(len(ciphertext)):
            if rail[i][j] == "*" and index < len(ciphertext):
                rail[i][j] = ciphertext[index]
                index += 1

    # read plaintext
    result = []
    row, col = 0, 0
    for i in range(len(ciphertext)):
        if row == 0:
            dir_down = True
        if row == rails - 1:
            dir_down = False
        if rail[row][col] != "*":
            result.append(rail[row][col])
            col += 1
        row += 1 if dir_down else -1
    return "".join(result)


# ---------------- Columnar Transposition Cipher ----------------
import math

def columnar_encrypt(plaintext, key):
    # Fix: Use key order as column indices, pad plaintext to fill matrix
    order = sorted(range(len(key)), key=lambda k: key[k])
    col = len(key)
    row = math.ceil(len(plaintext) / col)
    pad_len = row * col - len(plaintext)
    text_padded = plaintext + '_' * pad_len
    matrix = [['' for _ in range(col)] for _ in range(row)]
    k = 0
    for i in range(row):
        for j in range(col):
            if k < len(text_padded):
                matrix[i][j] = text_padded[k]
                k += 1
    result = []
    for idx in order:
        for i in range(row):
            result.append(matrix[i][idx])
    return "".join(result)

def columnar_decrypt(ciphertext, key):
    order = sorted(range(len(key)), key=lambda k: key[k])
    col = len(key)
    row = math.ceil(len(ciphertext) / col)
    matrix = [['' for _ in range(col)] for _ in range(row)]
    total_cells = row * col
    empty_cells = total_cells - len(ciphertext)
    col_lengths = [row] * col
    for i in range(empty_cells):
        col_lengths[order[-(i+1)]] -= 1
    k = 0
    for idx in order:
        for i in range(col_lengths[idx]):
            matrix[i][idx] = ciphertext[k]
            k += 1
    result = []
    for i in range(row):
        for j in range(col):
            if matrix[i][j] != '':
                result.append(matrix[i][j])
    return "".join(result).rstrip('_')


# ---------------- Monoalphabetic Substitution Cipher ----------------
import string

def generate_monoalphabetic_key():
    import random
    letters = list(string.ascii_uppercase)
    shuffled = letters[:]
    random.shuffle(shuffled)
    return dict(zip(letters, shuffled)), dict(zip(shuffled, letters))

def monoalphabetic_encrypt(plaintext, key_map):
    result = ""
    for char in plaintext.upper():
        if char.isalpha():
            result += key_map[char]
        else:
            result += char
    return result

def monoalphabetic_decrypt(ciphertext, reverse_map):
    result = ""
    for char in ciphertext.upper():
        if char.isalpha():
            result += reverse_map[char]
        else:
            result += char
    return result

# ---------------- Example Usage ----------------


msg = "HELLO WORLD"
print("\n--- Caesar Cipher ---")
caesar_ct = caesar_encrypt(msg, 3)
caesar_pt = caesar_decrypt(caesar_ct, 3)
print("Encrypted:", caesar_ct)
print("Decrypted:", caesar_pt)

print("\n--- Multiplicative Cipher ---")
mult_ct = multiplicative_encrypt(msg, 5)
mult_pt = multiplicative_decrypt(mult_ct, 5)
print("Encrypted:", mult_ct)
print("Decrypted:", mult_pt)

print("\n--- Affine Cipher ---")
affine_ct = affine_encrypt(msg, 5, 8)
affine_pt = affine_decrypt(affine_ct, 5, 8)
print("Encrypted:", affine_ct)
print("Decrypted:", affine_pt)

print("\n--- Vigenere Cipher ---")
vig_ct = vigenere_encrypt(msg, "KEY")
vig_pt = vigenere_decrypt(vig_ct, "KEY")
print("Encrypted:", vig_ct)
print("Decrypted:", vig_pt)

print("\n--- Autokey Cipher ---")
autokey_ct = autokey_encrypt(msg, "K")
autokey_pt = autokey_decrypt(autokey_ct, "K")
print("Encrypted:", autokey_ct)
print("Decrypted:", autokey_pt)

print("\n--- Hill Cipher ---")
hill_key = np.array([[3, 3], [2, 5]])
hill_msg = "HELP"
hill_ct = hill_encrypt(hill_msg, hill_key)
hill_pt = hill_decrypt(hill_ct, hill_key)
print("Encrypted:", hill_ct)
print("Decrypted:", hill_pt)

print("\n--- Playfair Cipher ---")
playfair_ct = playfair_encrypt(msg, "KEYWORD")
playfair_pt = playfair_decrypt(playfair_ct, "KEYWORD")
print("Encrypted:", playfair_ct)
print("Decrypted:", playfair_pt)

print("\n--- Rail Fence Cipher ---")
rail_ct = railfence_encrypt(msg, 3)
rail_pt = railfence_decrypt(rail_ct, 3)
print("Encrypted:", rail_ct)
print("Decrypted:", rail_pt)

print("\n--- Columnar Transposition Cipher ---")
col_ct = columnar_encrypt(msg, "SECRET")
col_pt = columnar_decrypt(col_ct, "SECRET")
print("Encrypted:", col_ct)
print("Decrypted:", col_pt)

print("\n--- Monoalphabetic Substitution Cipher ---")
key_map, reverse_map = generate_monoalphabetic_key()
mono_ct = monoalphabetic_encrypt(msg, key_map)
mono_pt = monoalphabetic_decrypt(mono_ct, reverse_map)
print("Encrypted:", mono_ct)
print("Decrypted:", mono_pt)

print("\n--- DES Cipher ---")
des_encrypted, des_decrypted = des_encrypt_decrypt(msg)
print("Encrypted (hex):", des_encrypted.hex())
print("Decrypted:", des_decrypted)

print("\n--- AES Cipher ---")
aes_encrypted, aes_decrypted = aes_encrypt_decrypt(msg)
print("Encrypted (hex):", aes_encrypted.hex())
print("Decrypted:", aes_decrypted)

print("\n--- Blowfish Cipher ---")
blow_encrypted, blow_decrypted = blowfish_encrypt_decrypt(msg)
print("Encrypted (hex):", blow_encrypted.hex())
print("Decrypted:", blow_decrypted)

print("\n--- RC4 (ARC4) Cipher ---")
rc4_encrypted, rc4_decrypted = rc4_encrypt_decrypt(msg)
print("Encrypted (hex):", rc4_encrypted.hex())
print("Decrypted:", rc4_decrypted)

print("\n--- ChaCha20 Cipher ---")
chacha_encrypted, chacha_decrypted = chacha20_encrypt_decrypt(msg)
print("Encrypted (hex):", chacha_encrypted.hex())
print("Decrypted:", chacha_decrypted)


# --- Hybrid Cipher Examples ---
print("\n--- Hybrid Cipher Examples ---")

# 1. Caesar -> AES
caesar_first = caesar_encrypt(msg, 4)
aes_enc, aes_dec = aes_encrypt_decrypt(caesar_first)
print("Caesar->AES Encrypted (hex):", aes_enc.hex())
print("Caesar->AES Decrypted:", caesar_decrypt(aes_dec, 4))

# 2. AES -> Caesar
aes_enc2, aes_dec2 = aes_encrypt_decrypt(msg)
try:
    caesar_on_aes = caesar_encrypt(aes_enc2.hex(), 4)
    print("AES->Caesar Encrypted:", caesar_on_aes)
    # Decrypting back (for demonstration, not practical)
    caesar_dec_on_aes = caesar_decrypt(caesar_on_aes, 4)
    print("AES->Caesar Decrypted (hex):", caesar_dec_on_aes)
except Exception as e:
    print("AES->Caesar: Not applicable (non-text data)")

# 3. DES -> Blowfish
des_enc, _ = des_encrypt_decrypt(msg)
blow_enc, blow_dec = blowfish_encrypt_decrypt(des_enc.hex())
print("DES->Blowfish Encrypted (hex):", blow_enc.hex())
print("DES->Blowfish Decrypted (should be DES hex):", blow_dec)

# 4. Blowfish -> DES
blow_enc2, _ = blowfish_encrypt_decrypt(msg)
des_enc2, des_dec2 = des_encrypt_decrypt(blow_enc2.hex()[:8].ljust(8, '0').encode())
print("Blowfish->DES Encrypted (hex):", des_enc2.hex())
print("Blowfish->DES Decrypted (should be Blowfish hex):", des_dec2)

# 5. RSA -> AES
rsa_enc, rsa_dec = rsa_encrypt_decrypt(msg)
aes_enc3, aes_dec3 = aes_encrypt_decrypt(rsa_enc.hex())
print("RSA->AES Encrypted (hex):", aes_enc3.hex())
print("RSA->AES Decrypted (should be RSA hex):", aes_dec3)

# 6. AES -> RSA (not practical, but for demonstration)
aes_enc4, aes_dec4 = aes_encrypt_decrypt(msg)
try:
    rsa_enc4, rsa_dec4 = rsa_encrypt_decrypt(aes_enc4.hex())
    print("AES->RSA Encrypted (hex):", rsa_enc4.hex())
    print("AES->RSA Decrypted (should be AES hex):", rsa_dec4)
except Exception as e:
    print("AES->RSA: Not applicable (data too large for RSA block)")

# 7. RC4 -> ChaCha20
rc4_enc, _ = rc4_encrypt_decrypt(msg)
chacha_enc, chacha_dec = chacha20_encrypt_decrypt(rc4_enc.hex())
print("RC4->ChaCha20 Encrypted (hex):", chacha_enc.hex())
print("RC4->ChaCha20 Decrypted (should be RC4 hex):", chacha_dec)

# 8. ChaCha20 -> RC4
chacha_enc2, _ = chacha20_encrypt_decrypt(msg)
rc4_enc2, rc4_dec2 = rc4_encrypt_decrypt(chacha_enc2.hex())
print("ChaCha20->RC4 Encrypted (hex):", rc4_enc2.hex())
print("ChaCha20->RC4 Decrypted (should be ChaCha20 hex):", rc4_dec2)

# --- Hybrid Traditional Cipher Examples ---
print("\n--- Hybrid Traditional Cipher Examples ---")

# Vigenere -> Rail Fence
vig_ct = vigenere_encrypt(msg, "KEY")
rf_ct = railfence_encrypt(vig_ct, 3)
rf_pt = railfence_decrypt(rf_ct, 3)
vig_pt = vigenere_decrypt(rf_pt, "KEY")
print("Vigenere->Rail Fence Encrypted:", rf_ct)
print("Vigenere->Rail Fence Decrypted:", vig_pt)

# Rail Fence -> Vigenere
rf_ct2 = railfence_encrypt(msg, 3)
vig_ct2 = vigenere_encrypt(rf_ct2, "KEY")
vig_pt2 = vigenere_decrypt(vig_ct2, "KEY")
rf_pt2 = railfence_decrypt(vig_pt2, 3)
print("Rail Fence->Vigenere Encrypted:", vig_ct2)
print("Rail Fence->Vigenere Decrypted:", rf_pt2)


# Columnar -> Playfair (remove non-alpha chars for Playfair)
col_ct = columnar_encrypt(msg, "SECRET")
col_ct_alpha = ''.join([c for c in col_ct if c.isalpha()])
playfair_ct = playfair_encrypt(col_ct_alpha, "KEYWORD")
playfair_pt = playfair_decrypt(playfair_ct, "KEYWORD")
col_pt = columnar_decrypt(playfair_pt, "SECRET")
print("Columnar->Playfair Encrypted:", playfair_ct)
print("Columnar->Playfair Decrypted:", col_pt)

# Playfair -> Columnar (remove non-alpha chars for Playfair decryption)
playfair_ct2 = playfair_encrypt(msg, "KEYWORD")
col_ct2 = columnar_encrypt(playfair_ct2, "SECRET")
col_ct2_alpha = ''.join([c for c in col_ct2 if c.isalpha()])
col_pt2 = columnar_decrypt(col_ct2_alpha, "SECRET")
playfair_pt2 = playfair_decrypt(col_pt2, "KEYWORD")
print("Playfair->Columnar Encrypted:", col_ct2)
print("Playfair->Columnar Decrypted:", playfair_pt2)

# Vigenere -> Columnar
vig_ct3 = vigenere_encrypt(msg, "KEY")
col_ct3 = columnar_encrypt(vig_ct3, "SECRET")
col_pt3 = columnar_decrypt(col_ct3, "SECRET")
vig_pt3 = vigenere_decrypt(col_pt3, "KEY")
print("Vigenere->Columnar Encrypted:", col_ct3)
print("Vigenere->Columnar Decrypted:", vig_pt3)

# Columnar -> Vigenere
col_ct4 = columnar_encrypt(msg, "SECRET")
vig_ct4 = vigenere_encrypt(col_ct4, "KEY")
vig_pt4 = vigenere_decrypt(vig_ct4, "KEY")
col_pt4 = columnar_decrypt(vig_pt4, "SECRET")
print("Columnar->Vigenere Encrypted:", vig_ct4)
print("Columnar->Vigenere Decrypted:", col_pt4)

print("\n--- RSA Cipher ---")
rsa_encrypted, rsa_decrypted = rsa_encrypt_decrypt(msg)
print("Encrypted (hex):", rsa_encrypted.hex())
print("Decrypted:", rsa_decrypted)