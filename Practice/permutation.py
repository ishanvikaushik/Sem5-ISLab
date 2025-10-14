def permutation_encrypt(text, key):
    n = len(key)
    while len(text) % n != 0:
        text += 'X'
    blocks = [text[i:i+n] for i in range(0, len(text), n)]
    cipher = ""
    for block in blocks:
        cipher += ''.join(block[i-1] for i in key)
    return cipher

def permutation_decrypt(cipher, key):
    n = len(key)
    blocks = [cipher[i:i+n] for i in range(0, len(cipher), n)]
    plain = ""
    for block in blocks:
        plain_block = ['']*n
        for i, pos in enumerate(key):
            plain_block[pos-1] = block[i]
        plain += ''.join(plain_block)
    return plain.rstrip('X')

# Example
pt = "HELLOWORLD"
key = [3,1,2]   # permutation order
ct = permutation_encrypt(pt, key)
print("Encrypted:", ct)
print("Decrypted:", permutation_decrypt(ct, key))