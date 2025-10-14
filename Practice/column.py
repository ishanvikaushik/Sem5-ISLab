import math

def columnar_encrypt(text, key):
    order = sorted(range(len(key)), key=lambda k: key[k])
    col = len(key)
    row = math.ceil(len(text) / col)
    # Pad text to fill the matrix
    pad_len = row * col - len(text)
    text_padded = text + '_' * pad_len  # Use '_' as padding character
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

def columnar_decrypt(cipher, key):
    order = sorted(range(len(key)), key=lambda k: key[k])
    col = len(key)
    row = math.ceil(len(cipher) / col)
    matrix = [['' for _ in range(col)] for _ in range(row)]

    # Calculate the number of filled cells in the last row
    total_cells = row * col
    empty_cells = total_cells - len(cipher)

    # Determine how many rows each column will have
    col_lengths = [row] * col
    for i in range(empty_cells):
        col_lengths[order[-(i+1)]] -= 1

    k = 0
    for idx in order:
        for i in range(col_lengths[idx]):
            matrix[i][idx] = cipher[k]
            k += 1

    result = []
    for i in range(row):
        for j in range(col):
            if matrix[i][j] != '':
                result.append(matrix[i][j])
    # Remove padding characters
    return "".join(result).rstrip('_')

# Example
pt = "HELLOWORLD"
key = "KEY"
ct = columnar_encrypt(pt, key)
print("Encrypted:", ct)
print("Decrypted:", columnar_decrypt(ct, key))
