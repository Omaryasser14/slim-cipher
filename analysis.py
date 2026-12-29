"""Measure diffusion and key use. Run: python analysis.py"""

import random

from slim import BLOCK_BITS, KEY_BITS, encrypt, generate_subkeys, round_function


def window_schedule(key):
    """The first version of this project: a sliding window over the key."""
    return [(key >> i) & 0xFFFF for i in range(32)]


def encrypt_with(schedule, plaintext, key, rounds=32):
    left, right = plaintext >> 16, plaintext & 0xFFFF
    for subkey in schedule(key)[:rounds]:
        left, right = right, left ^ round_function(right, subkey)
    return (left << 16) | right


def avalanche(schedule, flip_key, rounds=32, samples=200, seed=1):
    """Average percentage of ciphertext bits that change per flipped input bit."""
    rng = random.Random(seed)
    bits = KEY_BITS if flip_key else BLOCK_BITS
    changed = 0
    for _ in range(samples):
        plaintext, key = rng.getrandbits(BLOCK_BITS), rng.getrandbits(KEY_BITS)
        base = encrypt_with(schedule, plaintext, key, rounds)
        for bit in range(bits):
            mask = 1 << bit
            other = (encrypt_with(schedule, plaintext, key ^ mask, rounds) if flip_key
                     else encrypt_with(schedule, plaintext ^ mask, key, rounds))
            changed += bin(base ^ other).count("1")
    return 100 * changed / (samples * bits * BLOCK_BITS)


def unused_key_bits(schedule, samples=20, seed=1):
    """Key bits that never changed the ciphertext in any sample."""
    rng = random.Random(seed)
    pairs = [(rng.getrandbits(BLOCK_BITS), rng.getrandbits(KEY_BITS)) for _ in range(samples)]
    return [bit for bit in range(KEY_BITS)
            if all(encrypt_with(schedule, p, k) == encrypt_with(schedule, p, k ^ (1 << bit))
                   for p, k in pairs)]


def main():
    assert encrypt_with(generate_subkeys, 0x01234567, 1) == encrypt(0x01234567, 1)
    print(f"{'Key schedule':<18}{'Unused key bits':>16}{'Plaintext avalanche':>21}{'Key avalanche':>15}")
    for name, schedule in (("Sliding window", window_schedule), ("SLIM", generate_subkeys)):
        print(f"{name:<18}{len(unused_key_bits(schedule)):>16}"
              f"{avalanche(schedule, False):>20.1f}%{avalanche(schedule, True):>14.1f}%")
    print("\nPlaintext avalanche by number of rounds (SLIM)")
    for rounds in (1, 2, 4, 6, 8, 12, 16, 32):
        print(f"{rounds:>3} rounds: {avalanche(generate_subkeys, False, rounds):5.1f}%")


if __name__ == "__main__":
    main()
