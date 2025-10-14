import random

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def gen_key(q):
    key = random.randint(10**20, q)
    while gcd(q, key) != 1:
        key = random.randint(10**20, q)
    return key

def power(a, b, c):
    x = 1
    y = a
    while b > 0:
        if b % 2 != 0:
            x = (x * y) % c
        y = (y * y) % c
        b = int(b / 2)
    return x

def mod_inverse(a, m):
    m0, x0, x1 = m, 0, 1
    if m == 1:
        return 0
    while a > 1:
        if m == 0:  # Guard against division by zero
            raise ValueError("No modular inverse exists (division by zero)")
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += m0
    return x1


def encrypt(msg, q, h, g):
    en_msg = []
    k = gen_key(q)  # Private key for sender
    s = power(h, k, q)
    p = power(g, k, q)
    for i in range(0, len(msg)):
        en_msg.append(msg[i])
    for i in range(0, len(en_msg)):
        en_msg[i] = s * ord(en_msg[i])
    return en_msg, p

def decrypt(en_msg, p, key, q):

    dr_msg = []
    h = power(p, key, q)
    h_inv = mod_inverse(h, q)
    for i in range(0, len(en_msg)):
        dr_msg.append(chr(int((en_msg[i] * h_inv) % q)))
    return dr_msg

# --- Main Execution ---
msg = "Confidential Data"
q = random.randint(10**20, 10**50)
g = random.randint(2, q)
key = gen_key(q)  # Private key for receiver
h = power(g, key, q)

# --- Encryption ---
en_msg, p = encrypt(msg, q, h, g)

# --- Decryption ---
dr_msg = decrypt(en_msg, p, key, q)
d_msg = ''.join(dr_msg)

# --- Output ---
print("--- ElGamal Key Generation & Encryption ---")
print(f"Public Key (q): {q}")
print(f"Public Key (g): {g}")
print(f"Public Key (h): {h}")
print(f"Private Key (key): {key}")
print("-" * 30)
print(f"Original Message: {msg}")
print(f"Ciphertext (first 5 values): {en_msg[:5]}...")
print(f"Public key component p: {p}")
print("\n--- Decryption ---")
print(f"Decrypted Message: {d_msg}")
print("-" * 30)
print(f"Verification Successful: {msg == d_msg}")