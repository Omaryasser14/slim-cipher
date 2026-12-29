"""Command-line menu for the SLIM cipher."""

import re

from slim import decrypt, encrypt


def read_hex(prompt, digits):
    """Ask until the user enters exactly the given number of hex digits."""
    while True:
        value = input(prompt).strip()
        if re.fullmatch(rf"[0-9A-Fa-f]{{{digits}}}", value):
            return int(value, 16)
        print(f"Enter exactly {digits} hex digits (0-9, A-F).")


def main():
    print("SLIM block cipher (educational, not for real data)")
    while True:
        print("\n1. Encrypt\n2. Decrypt\n3. Exit")
        choice = input("Choose 1, 2 or 3: ").strip()
        if choice == "1":
            plaintext = read_hex("Plaintext (8 hex digits): ", 8)
            key = read_hex("Key (20 hex digits): ", 20)
            print(f"Ciphertext: {encrypt(plaintext, key):08X}")
        elif choice == "2":
            ciphertext = read_hex("Ciphertext (8 hex digits): ", 8)
            key = read_hex("Key (20 hex digits): ", 20)
            print(f"Plaintext: {decrypt(ciphertext, key):08X}")
        elif choice == "3":
            break
        else:
            print("Please enter 1, 2 or 3.")


if __name__ == "__main__":
    main()
