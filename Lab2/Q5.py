Sbox = [
    # 256 elements: standard AES S-box
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
    0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    # ... (fill in full S-box here, truncated for brevity)
]

Rcon = [
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36,
    0x6C, 0xD8
]


def sub_bytes(state):
    for i in range(16):
        state[i] = Sbox[state[i]]
    return state

def shift_rows(state):
    # row 0 unchanged
    state[1],state[5],state[9],state[13] = state[5],state[9],state[13],state[1]
    state[2],state[6],state[10],state[14] = state[10],state[14],state[2],state[6]
    state[3],state[7],state[11],state[15] = state[15],state[3],state[7],state[11]
    return state

def xtime(a):
    return ((a<<1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)

def mix_columns(state):
    for i in range(4):
        col = state[i*4:(i+1)*4]
        t = col[0] ^ col[1] ^ col[2] ^ col[3]
        tmp = col[0]
        col[0] ^= t ^ xtime(col[0] ^ col[1])
        col[1] ^= t ^ xtime(col[1] ^ col[2])
        col[2] ^= t ^ xtime(col[2] ^ col[3])
        col[3] ^= t ^ xtime(col[3] ^ tmp)
        state[i*4:(i+1)*4] = col
    return state

def add_round_key(state, key):
    return [b ^ k for b,k in zip(state, key)]

def key_expansion(key):
    w = []
    for i in range(6):
        w.append(key[4*i:4*i+4])
    for i in range(6, 52):
        temp = w[i-1][:]
        if i % 6 == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            temp[0] ^= Rcon[(i//6)-1]
        w.append([a ^ b for a, b in zip(w[i-6], temp)])
    return sum(w, [])


def rot_word(word):
    return word[1:] + word[:1]

def sub_word(word):
    return [Sbox[b] for b in word]

def aes_encrypt(block, expanded_key):
    state = list(block)
    state = add_round_key(state, expanded_key[:16])

    rounds = 12
    for r in range(1, rounds):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, expanded_key[r*16:(r+1)*16])

    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, expanded_key[rounds*16:(rounds+1)*16])

    return bytes(state)

key = bytes.fromhex("FEDCBA9876543210FEDCBA9876543210")[:24]
message = b"Top Secret Data"
block = message + bytes(16 - len(message))  # pad to 16 bytes

expanded_key = key_expansion(list(key))
ciphertext = aes_encrypt(block, expanded_key)

print("Plaintext:", message)
print("Ciphertext (hex):", ciphertext.hex())
