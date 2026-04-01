# nim-lioness

A Nim implementation of the **LIONESS** wide block cipher, constructed from **ChaCha20** and **BLAKE2b**.

LIONESS is a 4-round Luby-Rackoff cipher that encrypts arbitrarily large blocks (minimum 33 bytes) as a single unit. It is commonly used in mix networks (Sphinx packet format) and other privacy-preserving protocols where wide-block encryption is needed.

## Features

- BLAKE2b via [nimcrypto](https://github.com/cheatfate/nimcrypto) (battle-tested library)
- ChaCha20 stream cipher (original DJB variant, 256-bit key, 64-bit nonce)
- In-place encryption and decryption
- Byte-identical output with [lioness-rs](https://github.com/burdges/lioness-rs) (used by [Nym](https://github.com/nymtech/sphinx) and [Parity mixnet](https://github.com/paritytech/mixnet))
- Cross-implementation test vectors from the Rust crate

## Installation

```
nimble install lioness
```

Or add to your `.nimble` file:

```
requires "lioness >= 0.1.0"
```

## Usage

```nim
import lioness
import std/sysrand

# Generate a random 192-byte key
var key: LionessKey
discard urandom(key)

# Encrypt a block (must be >= 33 bytes)
var data = newSeq[byte](4096)
# ... fill data ...

lionessEncrypt(key, data)

# Decrypt
lionessDecrypt(key, data)
```

## Algorithm

LIONESS is a 4-round unbalanced Feistel cipher. The plaintext is split into a left half **L** (32 bytes, matching BLAKE2b-256 output) and a right half **R** (remainder).

The 192-byte key is divided into four subkeys:

| Subkey | Size    | Primitive |
|--------|---------|-----------|
| K1     | 32 bytes | ChaCha20 key |
| K2     | 64 bytes | BLAKE2b MAC key |
| K3     | 32 bytes | ChaCha20 key |
| K4     | 64 bytes | BLAKE2b MAC key |

**Encryption:**

1. `R = R XOR ChaCha20(key = L XOR K1, nonce = 0)`
2. `L = L XOR BLAKE2b-MAC(key = K2, data = R)`
3. `R = R XOR ChaCha20(key = L XOR K3, nonce = 0)`
4. `L = L XOR BLAKE2b-MAC(key = K4, data = R)`

**Decryption** applies the same operations in reverse order (4, 3, 2, 1).

## Testing

```
nimble test
```

Tests include ChaCha20 and BLAKE2b unit tests, LIONESS round-trip tests at various block sizes, and a cross-implementation test vector from [burdges/lioness-rs](https://github.com/burdges/lioness-rs).

## TODO

- [ ] Upstream ChaCha20 to [nimcrypto](https://github.com/cheatfate/nimcrypto) — currently the only hand-rolled primitive in this package. Once nimcrypto ships ChaCha20, this package can drop its custom implementation entirely.

## References

- Anderson, R. and Biham, E. "Two Practical and Provably Secure Block Ciphers: BEAR and LION" (1996)
- [RFC 7693 - BLAKE2](https://tools.ietf.org/html/rfc7693)
- [ChaCha20 specification](https://cr.yp.to/chacha/chacha-20080128.pdf)
- [lioness-rs](https://github.com/burdges/lioness-rs) — Rust implementation (Nym/Parity)
- [sphinx-packet](https://github.com/nymtech/sphinx) — Nym's Sphinx implementation using lioness

## License

MIT
