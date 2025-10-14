# Function to find modular inverse of a number under mod 26
def mod_inverse(a, m):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


# Function to perform matrix multiplication mod 26
def matrix_multiply(matrix, vector):
    result = [0, 0]
    for i in range(2):
        result[i] = sum(matrix[i][j] * vector[j] for j in range(2)) % 26
    return result


# Function to encrypt using Hill cipher (2x2 matrix)
def hill_encrypt(plaintext, key):
    # Convert plaintext to numbers (A=0, B=1, ..., Z=25)
    plaintext = plaintext.replace(" ", "").upper()
    if len(plaintext) % 2 != 0:
        plaintext += "X"  # Padding to make the length even

    ciphertext = ""
    for i in range(0, len(plaintext), 2):
        block = [ord(plaintext[i]) - 65, ord(plaintext[i + 1]) - 65]
        encrypted_block = matrix_multiply(key, block)
        ciphertext += chr(encrypted_block[0] + 65) + chr(encrypted_block[1] + 65)

    return ciphertext


# Function to decrypt using Hill cipher (2x2 matrix)
def hill_decrypt(ciphertext, key):
    # Calculate inverse of key matrix modulo 26
    determinant = key[0][0] * key[1][1] - key[0][1] * key[1][0]
    det_inv = mod_inverse(determinant, 26)

    # Adjugate matrix (swap the diagonal, negate the off-diagonals)
    inverse_key = [
        [key[1][1], -key[0][1]],
        [-key[1][0], key[0][0]]
    ]

    # Multiply each element by the modular inverse of the determinant
    inverse_key = [[(det_inv * element) % 26 for element in row] for row in inverse_key]

    # Convert ciphertext to numbers (A=0, B=1, ..., Z=25)
    ciphertext = ciphertext.replace(" ", "").upper()

    plaintext = ""
    for i in range(0, len(ciphertext), 2):
        block = [ord(ciphertext[i]) - 65, ord(ciphertext[i + 1]) - 65]
        decrypted_block = matrix_multiply(inverse_key, block)
        plaintext += chr(decrypted_block[0] + 65) + chr(decrypted_block[1] + 65)

    return plaintext


# Hill cipher 2x2 key matrix
key = [
    [3, 3],  # Example Hill cipher key
    [2, 7]
]

plaintext = "We live in an insecure world"

ciphertext = hill_encrypt(plaintext, key)
print(f"Hill Cipher - Encrypted: {ciphertext}")

decrypted_text = hill_decrypt(ciphertext, key)
print(f"Hill Cipher - Decrypted: {decrypted_text}")
