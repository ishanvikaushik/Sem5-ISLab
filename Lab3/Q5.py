import random
import time


def power(a, b, m):
    """Computes (a^b) % m efficiently."""
    return pow(a, b, m)


def main():
    # 1. Publicly agreed upon parameters
    p = 23  # A small prime number for simplicity
    g = 5  # A generator

    print("--- Diffie-Hellman Key Exchange ---")
    print(f"Public Parameters (p, g): ({p}, {g})\n")

    # --- Key Generation ---
    start_time = time.time()
    # Alice generates her keys
    alice_private_key = random.randint(1, p - 1)
    alice_public_key = power(g, alice_private_key, p)

    # Bob generates his keys
    bob_private_key = random.randint(1, p - 1)
    bob_public_key = power(g, bob_private_key, p)
    key_gen_time = time.time() - start_time

    print("--- Key Generation ---")
    print(f"Alice's Private Key: {alice_private_key}")
    print(f"Alice's Public Key: {alice_public_key}")
    print(f"Bob's Private Key: {bob_private_key}")
    print(f"Bob's Public Key: {bob_public_key}")
    print(f"Total Key Generation Time: {key_gen_time:.6f} seconds\n")

    # --- Key Exchange and Shared Secret Calculation ---
    start_time = time.time()

    alice_shared_secret = power(bob_public_key, alice_private_key, p)
    bob_shared_secret = power(alice_public_key, bob_private_key, p)
    key_exchange_time = time.time() - start_time

    print("--- Shared Secret Calculation ---")
    print(f"Alice's Shared Secret: {alice_shared_secret}")
    print(f"Bob's Shared Secret: {bob_shared_secret}")
    print(f"Key Exchange/Calculation Time: {key_exchange_time:.6f} seconds\n")

    print("--- Verification ---")
    if alice_shared_secret == bob_shared_secret:
        print("Success! Both peers have the same shared secret key.")
    else:
        print("Error! Shared secrets do not match.")


if __name__ == "__main__":
    main()
