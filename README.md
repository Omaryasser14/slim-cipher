# SLIM Block Cipher in Python

An educational implementation of [SLIM](https://doi.org/10.1109/ACCESS.2020.3036589), a lightweight block cipher for RFID and health devices, with tests and a diffusion analysis. It uses only the Python standard library.

**Do not use this to protect real data.** SLIM has a 32-bit block and no authentication, and this code is not constant-time.

| Block | Key | Rounds | Structure |
|---|---|---|---|
| 32 bits | 80 bits | 32 | Feistel network |

## Run it

```bash
git clone https://github.com/Omaryasser14/slim-cipher.git
cd slim-cipher
python main.py              # encrypt and decrypt from a menu
python -m unittest          # tests
python analysis.py          # diffusion measurements
```

Or from Python:

```python
from slim import encrypt, decrypt

key = 0x0123456789ABCDEF0123
ciphertext = encrypt(0x01234567, key)      # 0x977094AA
assert decrypt(ciphertext, key) == 0x01234567
```

## How it works

Each round changes one 16-bit half of the block:

```
L(i) = R(i-1)
R(i) = L(i-1) xor P( S( K(i) xor R(i-1) ) )
```

`S` applies the 4-bit S-box of PRESENT to each nibble, and `P` rearranges the 16 bits. Decryption is the same network with the round keys reversed.

The first five round keys are the 80-bit key itself. The other 27 come from rotations, XORs and the S-box, applied to moving windows over the two halves of the key.

## Results

The first version of this project used a simple sliding window as its key schedule. It encrypted and decrypted perfectly, but testing showed a serious flaw:

| Key schedule | Unused key bits | Plaintext avalanche | Key avalanche |
|---|---:|---:|---:|
| Sliding window (first version) | 33 of 80 | 50.0% | 28.7% |
| SLIM (this version) | 0 | 50.0% | 50.0% |

Avalanche is the share of ciphertext bits that change when one input bit is flipped. The ideal is 50%.

A Feistel network always decrypts its own output, even with a broken key schedule. **A successful round trip does not show that a cipher is correct.** The tests therefore also check each layer and the first eight round keys against hand-worked values, and check that every key bit matters.

## Accuracy

The original paper does not give the exact bit positions of the key schedule, so this code follows the description by [Chan et al.](https://doi.org/10.1016/j.heliyon.2023.e15257) Two details needed a decision:

- **3-bit rotation:** applied to the left half of the key (MSB), as in the original paper. Equation 3 in Chan et al. shows the other half.
- **P-box:** input bit `x` moves to position `P(x)`, with bit 0 as the least significant.

**The output has not been checked against official test vectors**, because the paper does not print any. If you have them, please open an issue.

## Files

| File | Purpose |
|---|---|
| `slim.py` | The cipher |
| `main.py` | Command-line menu |
| `analysis.py` | Avalanche and key-use measurements |
| `test_slim.py` | Tests |

## Team

Built by Amr Yehya Abdelmonem and Omar Yasser Mashhoor for the Computer Security course at MSA University, Spring 2026. The key schedule, tests and analysis were rewritten after the first version, with AI assistance (Claude).
