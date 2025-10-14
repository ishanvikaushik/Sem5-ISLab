# Create Playfair matrix
def generate_playfair_matrix(key):
    key = "".join(sorted(set(key), key=lambda x: key.index(x)))  # Remove duplicates
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J are treated as same letter
    matrix = []
    for char in key:
        if char not in matrix:
            matrix.append(char)
    for char in alphabet:
        if char not in matrix:
            matrix.append(char)
    return matrix

def playfair_encrypt(plaintext, key):
    matrix = generate_playfair_matrix(key.upper())
    # Preparing the plaintext (remove spaces and handle I/J)
    plaintext = plaintext.replace(" ", "").upper().replace('J', 'I')
    if len(plaintext) % 2 != 0:
        plaintext += "X"  # Padding
    # Encryption
    ciphertext = ""
    for i in range(0, len(plaintext), 2):
        a, b = plaintext[i], plaintext[i+1]
        row_a, col_a = divmod(matrix.index(a), 5)
        row_b, col_b = divmod(matrix.index(b), 5)
        if row_a == row_b:  # Same row
            ciphertext += matrix[row_a * 5 + (col_a + 1) % 5]
            ciphertext += matrix[row_b * 5 + (col_b + 1) % 5]
        elif col_a == col_b:  # Same column
            ciphertext += matrix[((row_a + 1) % 5) * 5 + col_a]
            ciphertext += matrix[((row_b + 1) % 5) * 5 + col_b]
        else:  # Rectangle
            ciphertext += matrix[row_a * 5 + col_b]
            ciphertext += matrix[row_b * 5 + col_a]
    return ciphertext

# Test Playfair cipher
plaintext = "The key is hidden under the door pad"
key = "GUIDANCE"

ciphertext = playfair_encrypt(plaintext, key)
print(f"Playfair Cipher - Encrypted: {ciphertext}")
