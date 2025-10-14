def mod_inverse(a,m=26):
    for x in range(1,m):
        if (a*x)%26==1:
            return x
    return None

def encrypt(plaintext,key):
    ciphertext=""
    for c in plaintext:
        if c!=" ":
            if c.isalpha():
                num=ord(c.upper())-65
                num=(num*key)%26
                ciphertext+=chr(num+65)
            else:
                ciphertext+=c
    return ciphertext

def decrypt(encrypted_text,key):
    inv=mod_inverse(key)
    if inv is None:
        return "Error: Key has no modular inverse, can't decrypt."
    de_text=""
    for c in encrypted_text:
        if c.isalpha():
            num=ord(c.upper())-65
            num=(num*inv)%26
            de_text+=chr(num+65)
    return de_text

text=input("Enter text to encrypt:")
key=int(input("Enter key:"))
encrypted_text=encrypt(text,key)
print("This is encrypted:",encrypted_text)
decrypted=decrypt(encrypted_text,key)
print("Decrypted:",decrypted)