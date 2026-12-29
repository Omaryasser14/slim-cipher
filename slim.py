"""SLIM: a 32-bit block cipher with an 80-bit key and 32 Feistel rounds.

Educational implementation of Aboushosha et al., IEEE Access 8 (2020).
Do not use it to protect real data.
"""

ROUNDS = 32
BLOCK_BITS = 32
KEY_BITS = 80

SBOX = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD,
        0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]

# Input bit x moves to output position PBOX[x]. Bit 0 is the least significant.
PBOX = [7, 13, 1, 8, 11, 14, 2, 5, 4, 10, 15, 0, 3, 6, 9, 12]


def substitute(value):
    """Apply the S-box to each of the four nibbles of a 16-bit value."""
    return sum(SBOX[(value >> shift) & 0xF] << shift for shift in (0, 4, 8, 12))


def permute(value):
    """Move every bit of a 16-bit value to its P-box position."""
    return sum(((value >> x) & 1) << PBOX[x] for x in range(16))


def rotate_left(value, count):
    """Rotate a 16-bit value left by count bits."""
    return ((value << count) | (value >> (16 - count))) & 0xFFFF


def round_function(right, subkey):
    return permute(substitute(right ^ subkey))


def generate_subkeys(key):
    """Derive the 32 round keys, each 16 bits, from the 80-bit key.

    K1 to K5 are the key itself, least significant 16 bits first. For K6 to K32
    the key is split into two halves of ten nibbles. Each step uses the next
    four nibbles of both halves, wrapping around at the end:

        sub = S(MSB xor (LSB <<< 2))
        K_i = sub xor (MSB <<< 3)

    K_i then replaces the four MSB nibbles, and sub replaces the LSB nibbles.
    """
    subkeys = [(key >> (16 * i)) & 0xFFFF for i in range(5)]
    lsb = [(key >> (4 * i)) & 0xF for i in range(10)]
    msb = [(key >> (4 * i)) & 0xF for i in range(10, 20)]

    for step in range(ROUNDS - 5):
        window = [(4 * step + i) % 10 for i in range(4)]
        low = sum(lsb[n] << (4 * i) for i, n in enumerate(window))
        high = sum(msb[n] << (4 * i) for i, n in enumerate(window))

        sub = substitute(high ^ rotate_left(low, 2))
        subkey = sub ^ rotate_left(high, 3)
        subkeys.append(subkey)

        for i, n in enumerate(window):
            msb[n] = (subkey >> (4 * i)) & 0xF
            lsb[n] = (sub >> (4 * i)) & 0xF
    return subkeys


def _check(value, bits, name):
    if not 0 <= value < 1 << bits:
        raise ValueError(f"{name} must be an unsigned {bits}-bit integer")


def encrypt(plaintext, key):
    _check(plaintext, BLOCK_BITS, "plaintext")
    _check(key, KEY_BITS, "key")
    left, right = plaintext >> 16, plaintext & 0xFFFF
    for subkey in generate_subkeys(key):
        left, right = right, left ^ round_function(right, subkey)
    return (left << 16) | right


def decrypt(ciphertext, key):
    _check(ciphertext, BLOCK_BITS, "ciphertext")
    _check(key, KEY_BITS, "key")
    left, right = ciphertext >> 16, ciphertext & 0xFFFF
    for subkey in reversed(generate_subkeys(key)):
        left, right = right ^ round_function(left, subkey), left
    return (left << 16) | right
