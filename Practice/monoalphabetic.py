import string
import random

def generate_key():
    letters = list(string.ascii_uppercase)
    shuffled = letters[:]
    random.shuffle(shuffled)
    return dict(zip(letters, shuffled))

def mono_encrypt(text, key):
    return ''.join(key.get(ch, ch) for ch in text.upper())

def mono_decrypt(cipher, key):
    rev = {v: k for k, v in key.items()}
    return ''.join(rev.get(ch, ch) for ch in cipher)

# Example
key = generate_key()
pt = "HELLOWORLD"
ct = mono_encrypt(pt, key)
print("Key:", key)
print("Encrypted:", ct)
print("Decrypted:", mono_decrypt(ct, key))
