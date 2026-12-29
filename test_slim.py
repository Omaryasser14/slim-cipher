import random
import unittest
from unittest.mock import patch

from analysis import avalanche, unused_key_bits
from main import read_hex
from slim import PBOX, SBOX, decrypt, encrypt, generate_subkeys, permute, rotate_left, substitute


class SlimTests(unittest.TestCase):
    def test_boxes_are_permutations(self):
        self.assertEqual(sorted(SBOX), list(range(16)))
        self.assertEqual(sorted(PBOX), list(range(16)))
        self.assertTrue(all(PBOX[x] != x for x in range(16)))  # design claim: no fixed points

    def test_layers_by_hand(self):
        self.assertEqual(substitute(0x0123), 0xC56B)
        self.assertEqual(permute(0x0001), 1 << 7)
        self.assertEqual(permute(0x8000), 1 << 12)
        self.assertEqual(rotate_left(0x8001, 2), 0x0006)

    def test_first_five_subkeys_are_the_key(self):
        self.assertEqual(generate_subkeys(0x99998888777766665555)[:5],
                         [0x5555, 0x6666, 0x7777, 0x8888, 0x9999])

    def test_subkeys_6_to_8_by_hand(self):
        # All-zero key. K6: S(0000)=CCCC, so K6=CCCC, MSB[0-3]=CCCC, LSB[0-3]=CCCC.
        # K7 uses untouched nibbles 4-7, so K7=CCCC. K8 uses nibbles 8,9,0,1:
        # both halves are CC00. CC00 <<< 2 = 3003; CC00 ^ 3003 = FC03; S = 24CB;
        # CC00 <<< 3 = 6006; K8 = 24CB ^ 6006 = 44CD.
        subkeys = generate_subkeys(0)
        self.assertEqual(len(subkeys), 32)
        self.assertEqual(subkeys[5:8], [0xCCCC, 0xCCCC, 0x44CD])

    def test_round_trip(self):
        rng = random.Random(0)
        cases = [(0, 0), (2**32 - 1, 2**80 - 1)]
        cases += [(rng.getrandbits(32), rng.getrandbits(80)) for _ in range(2000)]
        for plaintext, key in cases:
            self.assertEqual(decrypt(encrypt(plaintext, key), key), plaintext)

    def test_known_outputs_do_not_change(self):
        # Produced by this code: they catch accidental changes, not design errors.
        for plaintext, key, ciphertext in KNOWN_OUTPUTS:
            self.assertEqual(encrypt(plaintext, key), ciphertext)

    def test_every_key_bit_matters(self):
        self.assertEqual(unused_key_bits(generate_subkeys), [])

    def test_one_flipped_bit_changes_about_half_the_output(self):
        for flip_key in (False, True):
            self.assertAlmostEqual(avalanche(generate_subkeys, flip_key, samples=50), 50, delta=2)

    def test_out_of_range_input_is_rejected(self):
        for plaintext, key in ((1 << 32, 0), (-1, 0), (0, 1 << 80)):
            with self.assertRaises(ValueError):
                encrypt(plaintext, key)

    def test_menu_accepts_only_hex_digits(self):
        with patch("builtins.input", side_effect=["0x123456", "1_23_456", "123", "DEADbeef"]), patch("builtins.print"):
            self.assertEqual(read_hex("", 8), 0xDEADBEEF)


KNOWN_OUTPUTS = [
    (0x00000000, 0x00000000000000000000, 0xD9169DAB),
    (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFFFFFF, 0x0CF26E9A),
    (0x01234567, 0x0123456789ABCDEF0123, 0x977094AA),
    (0xDEADBEEF, 0xA1B2C3D4E5F6A1B2C3D4, 0xD59DCE38),
    (0xABCDEF01, 0x123456789ABCDEF01234, 0x45F46680),
]


if __name__ == "__main__":
    unittest.main()
