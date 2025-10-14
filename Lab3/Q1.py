import random

# Function to compute the greatest common divisor (GCD)
def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

# Function to find the modular multiplicative inverse
def mod_inverse(a, m):
    m0, x0, x1 = m, 0, 1
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += m0
    return x1

# Step 1: Key Generation
p = 61
q = 53
# Calculate n = p * q
n = p * q
# Calculate Euler's totient function: phi(n) = (p-1) * (q-1)
phi_n = (p - 1) * (q - 1)
# Choose e (public exponent) such that 1 < e < phi_n and gcd(e, phi_n) = 1
e = 17

# Calculate d (private exponent) such that (d * e) % phi_n = 1
d = mod_inverse(e, phi_n)
# Step 2: Encryption
message = "Asymmetric Encryption"

# message to a list of integers based on ASCII values
message_encoded = [ord(char) for char in message]

# Encrypt each character's integer representation
# Ciphertext = (plaintext ^ e) mod n
ciphertext = [pow(char_code, e, n) for char_code in message_encoded]

# Step 3: Decryption
# Plaintext = (ciphertext ^ d) mod n
decrypted_encoded = [pow(char_code, d, n) for char_code in ciphertext]

# Convert the list of integers back to a string
decrypted_message = "".join(chr(char_code) for char_code in decrypted_encoded)

# --- Output ---
print("--- RSA Key Generation ---")
print(f"Prime p: {p}")
print(f"Prime q: {q}")
print(f"Modulus n: {n}")
print(f"Public Exponent e: {e}")
print(f"Private Exponent d: {d}")
print("-" * 30)
print(f"Public Key (n, e): ({n}, {e})")
print(f"Private Key (n, d): ({n}, {d})")
print("\n--- Encryption & Decryption ---")
print(f"Original Message: {message}")
print(f"Ciphertext (list of integers): {ciphertext}")
print(f"Decrypted Message: {decrypted_message}")
print("-" * 30)
print(f"Verification Successful: {message == decrypted_message}")

