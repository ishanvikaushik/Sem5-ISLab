# Import all the necessary libraries for cryptography and time
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA512  # Changed from SHA256 to SHA512
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import datetime


# --- 1. Key Generation ---
def generate_rsa_keys():
    """Generates a new 2048-bit RSA key pair."""
    key = RSA.generate(2048)
    private_key = key
    public_key = key.publickey()
    return private_key, public_key


# --- 2. Patient's Actions ---
def customer_creates_record(customer_data, customer_private_key):
    """
    The patient encrypts, hashes, and signs their medical data.
    """
    print("--- CUSTOMER'S ACTIONS ---")

    # a. Generate a secret key for AES encryption
    aes_key = get_random_bytes(16)
    print("Generated a secret AES key for the file.")

    # b. Encrypt the file data using AES
    cipher_aes = AES.new(aes_key, AES.MODE_CBC)
    encrypted_data = cipher_aes.encrypt(pad(customer_data.encode('utf-8'), AES.block_size))
    iv = cipher_aes.iv
    print("Patient file has been encrypted with AES.")

    # c. Hash the *original* data using SHA-512
    hash_obj = SHA512.new(customer_data.encode('utf-8'))
    print("Created a SHA-512 hash of the original file.")

    # d. Sign the hash with the patient's RSA private key
    signer = pkcs1_15.new(customer_private_key)
    signature = signer.sign(hash_obj)
    print("Signed the hash with the patient's RSA private key.")

    # e. Get the current timestamp
    timestamp = datetime.datetime.now().isoformat()
    print(f"Timestamped at: {timestamp}")

    uploaded_package = {
        'encrypted_data': encrypted_data,
       # 'iv': iv,
        #'aes_key': aes_key,
        'signature': signature,
        'timestamp': timestamp
    }

    return uploaded_package


# --- 3. Doctor's Actions ---
def merchant_verifies_and_decrypts(package, customer_public_key):
    """
    The doctor receives the package, verifies the signature, and decrypts the file.
    """
    print("\n--- MERCHANT'S ACTIONS ---")

    # a. Decrypt the file data
    #aes_key = package['aes_key']
    #iv = package['iv']
    encrypted_data = package['encrypted_data']

    cipher_aes = AES.new(aes_key, AES.MODE_CBC, iv)
    decrypted_data_bytes = unpad(cipher_aes.decrypt(encrypted_data), AES.block_size)
    decrypted_data_string = decrypted_data_bytes.decode('utf-8')
    print("Doctor has decrypted the file.")

    # b. Verify the signature using SHA-512
    hash_obj = SHA512.new(decrypted_data_string.encode('utf-8'))
    signature = package['signature']

    verifier = pkcs1_15.new(customer_public_key)

    try:
        verifier.verify(hash_obj, signature)
        print("✅ SUCCESS: The patient's signature is valid.")
        is_signature_valid = True
    except (ValueError, TypeError):
        print("❌ FAILURE: The patient's signature is NOT valid. Data may be tampered with!")
        is_signature_valid = False

    return decrypted_data_string, is_signature_valid


# --- 4. Auditor's Actions ---
def auditor_certifies_record(package, decrypted_data, patient_public_key):
    """
    The auditor performs a full check of the record for compliance.
    """
    print("\n--- AUDITOR'S ACTIONS ---")
    print("Auditor is beginning verification...")

    # a. Check the timestamp
    timestamp = package['timestamp']
    print(f"Auditor confirms the record was timestamped at: {timestamp}")

    # b. Independently verify the signature using SHA-512
    hash_obj = SHA512.new(decrypted_data.encode('utf-8'))
    signature = package['signature']
    verifier = pkcs1_15.new(patient_public_key)

    try:
        verifier.verify(hash_obj, signature)
        print("✅ Auditor certifies that the digital signature is authentic.")
    except (ValueError, TypeError):
        print("❌ Auditor found a problem: The digital signature is NOT authentic.")


# --- Main Simulation ---
if __name__ == "__main__":
    # 1. Setup
    customer_private_key, customer_public_key = generate_rsa_keys()

    # 2. Customer creates a payment record
    payment_report = "Customer: Jane Smith. Amount: 72000. BankNo: 2311123. Payment completed."
    print("Original Customer File Content: '{}'".format(payment_report))

    uploaded_file = customer_creates_record(payment_report, customer_private_key)

    print("\n[Simulating file upload... Package sent to Merchant.]")

    # 3. Merchant receives and processes the file
    final_report, is_valid = merchant_verifies_and_decrypts(uploaded_file, customer_public_key)

    if is_valid:
        print("Merchant is now viewing the trusted payment report:")
        print("-> '{}'".format(final_report))

    # 4. Auditor checks the record
    if is_valid:
        auditor_certifies_record(uploaded_file, final_report, customer_public_key)



