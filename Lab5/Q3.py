import hashlib
import random
import string
import time

def generate_random_strings(num_strings=50, min_len=5, max_len=20):
    """Generate a list of random strings of varying lengths."""
    dataset = []
    for _ in range(num_strings):
        length = random.randint(min_len, max_len)
        rand_str = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
        dataset.append(rand_str)
    return dataset

def compute_hashes(dataset, algorithm):
    """Compute hashes for a dataset using the specified algorithm."""
    hash_func = getattr(hashlib, algorithm)
    hashes = []
    start_time = time.time()
    for item in dataset:
        hash_value = hash_func(item.encode()).hexdigest()
        hashes.append((item, hash_value))
    elapsed_time = time.time() - start_time
    return hashes, elapsed_time

def detect_collisions(hashes):
    """Detect collisions in a list of (original_string, hash_value) tuples."""
    hash_map = {}
    collisions = []
    for original, hsh in hashes:
        if hsh in hash_map and hash_map[hsh] != original:
            collisions.append((hash_map[hsh], original, hsh))
        else:
            hash_map[hsh] = original
    return collisions

def run_experiment():
    num_strings = random.randint(50, 100)
    print(f"Generating {num_strings} random strings...")
    dataset = generate_random_strings(num_strings=num_strings, min_len=5, max_len=20)

    algorithms = ['md5', 'sha1', 'sha256']
    results = {}

    for algo in algorithms:
        print(f"\nComputing hashes using {algo.upper()}...")
        hashes, elapsed_time = compute_hashes(dataset, algo)
        collisions = detect_collisions(hashes)
        results[algo] = {
            'time': elapsed_time,
            'collisions': collisions,
            'num_collisions': len(collisions)
        }
        print(f"Time taken for {algo.upper()}: {elapsed_time:.6f} seconds")
        if collisions:
            print(f"Collisions detected ({len(collisions)}):")
            for c in collisions:
                print(f"  Collision between '{c[0]}' and '{c[1]}', Hash: {c[2]}")
        else:
            print("No collisions detected.")

    return results

if __name__ == "__main__":
    run_experiment()
