def encrypt(plaintext,key):
    ciphertext=""
    for c in plaintext:
        num=ord(c)-65
        num=(num+key)%26
        ciphertext+=chr(num+65)
    return ciphertext

def decrypt(encrypted_text,key):
    text=""
    for c in encrypted_text:
        num=ord(c)-65
        num=(num-key)%26
        text+=chr(num+65)
    return text

def preprocess(text):
    result=""
    for c in text:
        if(c!=" "):
            result+=c.upper()
    return result

text=input("Enter text to encrypt:")
key=int(input("Enter key:"))
plaintext=preprocess(text)
encrypted_text=encrypt(plaintext,key)
print("This is encrypted:",encrypted_text)
decrypted=decrypt(encrypted_text,key)
print("Decrypted:",decrypted)
