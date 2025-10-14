def gcd(a, b):
    """Compute the greatest common divisor of a and b."""
    while b:
        a, b = b, a % b
    return a


def mod_inverse(a, m):
    """Find the modular inverse of a under modulus m."""
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def affine_brute_force(ciphertext, known_plaintext, known_ciphertext):
    for a in range(1, 26, 2):  # a must be coprime with 26, so we check odd numbers
        if gcd(a, 26) != 1:  # Skip a values that aren't coprime with 26
            continue
        for b in range(26):  # b can be any value between 0 and 25
            # Try to decrypt using (a, b)
            decrypted = "".join([chr(((ord(c) - 65 - b) * mod_inverse(a, 26)) % 26 + 65) for c in ciphertext])

            if decrypted.startswith(known_plaintext):
                print(f"Found a, b: {a}, {b}")
                return decrypted
    return None  # If no solution is found


ciphertext = "XPALASXYFGFUKPXUSOGEUTKCDGEXANMGNVS"
known_plaintext = "ab"
known_ciphertext = "GL"

decrypted_text = affine_brute_force(ciphertext, known_plaintext, known_ciphertext)
print(f"Brute-force Affine Cipher Decrypted Message: {decrypted_text}")
